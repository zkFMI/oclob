
use super::*;
use curve25519_dalek::scalar::Scalar;
use oclob_core::application_crypto::SigningKey;
use oclob_core::{MpcBatchResult, MpcSlotResult, SecretOrder, Side, TimeInForce};
use oclob_edge::{EdgeOrderBundle, NodeEncryptionKey};
use oclob_ordering::OrderingCommittee;
use zkfmi_zk::pedersen::Pedersen;
use zkpi::handles::Identity;
use zkpi_defmi_sdk::application::oclob_manifest_v1;
use zkpi_defmi_sdk::reservation::{ReservationPermit, ReservationRole};

fn temp_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "oclob-node-{label}-{}-{:016x}/shares.bin",
        std::process::id(),
        rand::random::<u64>()
    ))
}

fn order(price: u64, quantity: u64, nonce: u8) -> SecretOrder {
    SecretOrder::new(
        "JGB10Y-JPY",
        Side::Sell,
        price,
        quantity,
        TimeInForce::GoodTilCancelled,
        2_000_000_000,
        [1; 32],
        [nonce; 32],
        [nonce.wrapping_add(1); 32],
    )
    .unwrap()
}

fn ioc_order(price: u64, quantity: u64, nonce: u8) -> SecretOrder {
    SecretOrder::new(
        "JGB10Y-JPY",
        Side::Buy,
        price,
        quantity,
        TimeInForce::ImmediateOrCancel,
        2_000_000_000,
        [2; 32],
        [nonce; 32],
        [nonce.wrapping_add(1); 32],
    )
    .unwrap()
}

fn keyset() -> (
    [NodeDecryptionKey; MPC_PARTIES],
    [NodeEncryptionKey; MPC_PARTIES],
) {
    let private = std::array::from_fn(|_| NodeDecryptionKey::generate().unwrap());
    let public = std::array::from_fn(|party| private[party].public_key().unwrap());
    (private, public)
}

fn zero_persistence_file(wires: usize) -> Vec<u8> {
    let prime = ((1_u128 << 89) - 1).to_be_bytes();
    let first = prime.iter().position(|byte| *byte != 0).unwrap();
    let prime = &prime[first..];
    let mut header = Vec::new();
    header.extend_from_slice(b"Shamir gfp");
    header.push(0);
    header.extend_from_slice(&(prime.len() as u32).to_le_bytes());
    header.extend_from_slice(prime);
    header.extend_from_slice(&0_u32.to_le_bytes());
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(header.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&header);
    bytes.resize(bytes.len() + wires * 16, 0);
    bytes
}

#[test]
fn each_store_accepts_only_its_ciphertext_and_survives_restart() {
    let (private, public) = keyset();
    let signer = SigningKey::generate(&mut rand::rngs::OsRng);
    let bundle = EdgeOrderBundle::create(
        &order(100, 40, 3),
        [4; 32],
        [5; 32],
        &signer,
        &public,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let manifest = bundle.manifest().clone();
    let deliveries = bundle.into_deliveries();
    let path = temp_path("restart");
    let key_raw = private[0].raw_private_key().unwrap();
    let mut store = NodeShareStore::open(&path, 0, private[0].clone()).unwrap();
    assert_eq!(
        store
            .ingest(
                manifest.clone(),
                deliveries[0].1.clone(),
                deliveries[0].2.clone(),
                1_900_000_000,
            )
            .unwrap(),
        IngestOutcome::Stored { generation: 1 }
    );
    assert_eq!(
        store
            .ingest(
                manifest.clone(),
                deliveries[0].1.clone(),
                deliveries[0].2.clone(),
                1_900_000_000,
            )
            .unwrap(),
        IngestOutcome::AlreadyPresent { generation: 1 }
    );
    assert!(store
        .ingest(
            manifest.clone(),
            deliveries[1].1.clone(),
            deliveries[1].2.clone(),
            1_900_000_000,
        )
        .is_err());
    drop(store);
    let reopened =
        NodeShareStore::open(&path, 0, NodeDecryptionKey::from_raw(key_raw).unwrap()).unwrap();
    assert_eq!(reopened.status().unwrap().record_count, 1);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn randomized_private_state_receipt_is_first_write_exact_after_restart_and_tamper_evident() {
    let (private, public) = keyset();
    let participant = SigningKey::generate(&mut rand::rngs::OsRng);
    let coordinator = SigningKey::generate(&mut rand::rngs::OsRng);
    let receipt_signer = SigningKey::generate(&mut rand::rngs::OsRng);
    let bundle = EdgeOrderBundle::create(
        &order(100, 40, 71),
        [72; 32],
        [73; 32],
        &participant,
        &public,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let manifest = bundle.manifest().clone();
    let delivery = bundle.into_deliveries();
    let path = temp_path("private-receipt-retry");
    let private_root = path.parent().unwrap().join("private-state");
    let mut store = NodeShareStore::open(&path, 0, private[0].clone()).unwrap();
    store
        .ingest(
            manifest.clone(),
            delivery[0].1.clone(),
            delivery[0].2.clone(),
            1_900_000_000,
        )
        .unwrap();
    let mut committee = OrderingCommittee::deterministic_for_demo().unwrap();
    let plan = executor::RoundPlan::sign(
        committee
            .certify(
                "JGB10Y-JPY",
                manifest.commitment,
                1_900_000_100,
                1_900_000_000,
            )
            .unwrap(),
        vec![],
        1_900_000_000,
        1_900_000_100,
        &coordinator,
    )
    .unwrap();
    let private_bytes = zero_persistence_file(PERSISTENCE_WIRES);
    let private_digest: Digest32 = Sha256::digest(&private_bytes).into();
    let round_root = private_root.join(hex::encode(plan.round_id));
    fs::create_dir_all(&round_root).unwrap();
    fs::write(round_root.join("Transactions-P0.data"), private_bytes).unwrap();
    store.bind_private_state_root(&private_root).unwrap();
    let result = MpcBatchResult {
        slots: vec![
            MpcSlotResult {
                matched: false,
                trade_price: 0,
                trade_quantity: 0,
            };
            MAX_MATCH_SLOTS
        ],
        arriving_remaining: 40,
        public_levels: None,
    };
    let execution = executor::NodeExecutionReceipt {
        version: 2,
        party: 0,
        round_id: plan.round_id,
        generation: store.status().unwrap().generation,
        round_commitment: [74; 32],
        program_sha256: [75; 32],
        artifact_sha256: [76; 32],
        private_parent_digest: store.private_parent_digest(&[], manifest.commitment),
        private_state_sha256: private_digest,
        public_output_sha256: public_output_digest(&result),
        result,
        execution_ms: 1,
        depth_attestation: None,
        signer: receipt_signer.verifying_key().to_bytes(),
        signature: Vec::new(),
    }
    .signed_fixture(&receipt_signer);
    store.record_completed_round(execution.clone()).unwrap();
    let finality = PrivateStateFinality {
        round_id: plan.round_id,
        public_output_sha256: execution.public_output_sha256,
        transition_digest: [77; 32],
        canonical_receipt_digest: [78; 32],
        canonical_height: 9,
    };

    let first = store
        .finalize_private_round(&plan, &finality, &receipt_signer)
        .unwrap();
    first
        .verify(&execution, &finality, 0, &receipt_signer.verifying_key())
        .unwrap();
    let first_wire = serde_json::to_vec(&first).unwrap();
    let saved = fs::read(&path).unwrap();
    let retry = store
        .finalize_private_round(&plan, &finality, &receipt_signer)
        .unwrap();
    assert_eq!(serde_json::to_vec(&retry).unwrap(), first_wire);
    assert_eq!(fs::read(&path).unwrap(), saved);

    drop(store);
    let mut reopened = NodeShareStore::open(&path, 0, private[0].clone()).unwrap();
    let restored = reopened
        .finalize_private_round(&plan, &finality, &receipt_signer)
        .unwrap();
    assert_eq!(serde_json::to_vec(&restored).unwrap(), first_wire);
    assert_eq!(fs::read(&path).unwrap(), saved);
    assert!(reopened
        .finalize_private_round(&plan, &finality, &SigningKey::from_bytes(&[99; 64]),)
        .is_err());
    assert_eq!(fs::read(&path).unwrap(), saved);

    let original = reopened.state.clone();
    reopened
        .state
        .finalized_private_rounds
        .get_mut(&hex::encode(plan.round_id))
        .unwrap()
        .private_state_receipt
        .as_mut()
        .unwrap()
        .signature = vec![0; 64];
    reopened.persist().unwrap();
    let legacy = fs::read(&path).unwrap();
    assert!(NodeShareStore::open(&path, 0, private[0].clone()).is_err());
    assert_eq!(fs::read(&path).unwrap(), legacy);

    reopened.state = original.clone();
    reopened.state.version = 11;
    reopened.persist().unwrap();
    let v11 = fs::read(&path).unwrap();
    assert!(NodeShareStore::open(&path, 0, private[0].clone()).is_err());
    assert_eq!(fs::read(&path).unwrap(), v11);

    for offset in [14 + 1984, 14 + 1984 + 64] {
        reopened.state = original.clone();
        reopened
            .state
            .finalized_private_rounds
            .get_mut(&hex::encode(plan.round_id))
            .unwrap()
            .private_state_receipt
            .as_mut()
            .unwrap()
            .signature[offset] ^= 1;
        reopened.persist().unwrap();
        let corrupt = fs::read(&path).unwrap();
        assert!(NodeShareStore::open(&path, 0, private[0].clone()).is_err());
        assert_eq!(fs::read(&path).unwrap(), corrupt);
    }
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn node_requires_pinned_defmi_permit_and_rejects_reservation_reuse() {
    let (private, public) = keyset();
    let participant = Identity::from_seed([81; 32]).handle(b"defmi:oclob:v1");
    let order = SecretOrder::new(
        "JGB10Y-JPY",
        Side::Buy,
        101,
        40,
        TimeInForce::ImmediateOrCancel,
        2_000_000_000,
        participant.point.compress().to_bytes(),
        [82; 32],
        [83; 32],
    )
    .unwrap();
    let defmi_id = [84; 32];
    let permit_signer = SigningKey::from_bytes(&[85; 64]);
    let side_blinding = Scalar::from(86_u64);
    let reserve_blinding = Scalar::from(87_u64);
    let key = Pedersen::new(b"qomm:defmi:v1");
    let permit = ReservationPermit {
        version: 3,
        role: ReservationRole::Taker,
        application_binding: oclob_manifest_v1().digest().unwrap(),
        venue_id: [88; 32],
        defmi_id,
        canonical_state_root: [89; 32],
        accepted_height: 11,
        order_commitment: order.commitment().0,
        participant_handle: order.participant_handle(),
        entity_commitment: [95; 32],
        reservation_id: [90; 32],
        facility_id: [91; 32],
        asset_id: [92; 32],
        amount_commitment: key
            .commit(&Scalar::from(order.reservation_limit()), &reserve_blinding)
            .compress()
            .to_bytes(),
        escrow_note_id: [96; 32],
        delegation_digest: [97; 32],
        side_commitment: key
            .commit(
                &Scalar::from(u64::from(order.side().wire())),
                &side_blinding,
            )
            .compress()
            .to_bytes(),
        authority_digest: [93; 32],
        reserve_receipt_digest: [94; 32],
        reservation_sequence: 4,
        valid_until: 2_000_000_001,
        signer_public: permit_signer.hybrid_public_key(),
        signature: Vec::new(),
    }
    .sign(&permit_signer.raw_hybrid_signer())
    .unwrap();
    let make_bundle = |permit: &ReservationPermit, signer: &SigningKey| {
        let reblinding = Scalar::from(103_u64);
        let admission = zkpi_defmi_sdk::admission::ReservationAdmission::from_permit(
            permit,
            &reblinding,
            &permit_signer.raw_hybrid_signer(),
            &[91; 32],
        )
        .unwrap();
        EdgeOrderBundle::create_with_reservation_admission(
            &order,
            &participant,
            [95; 32],
            &admission,
            &permit_signer.hybrid_public_key(),
            side_blinding,
            reserve_blinding + reblinding,
            signer,
            &public,
            1_900_000_000,
            &mut rand::rngs::OsRng,
        )
        .unwrap()
    };
    let first = make_bundle(&permit, &SigningKey::from_bytes(&[96; 64]));
    let mut reissued = permit.clone();
    reissued.canonical_state_root = [98; 32];
    reissued.accepted_height += 1;
    reissued.signature.clear();
    reissued = reissued.sign(&permit_signer.raw_hybrid_signer()).unwrap();
    assert_ne!(permit.digest().unwrap(), reissued.digest().unwrap());
    let second = make_bundle(&reissued, &SigningKey::from_bytes(&[97; 64]));
    let first_manifest = first.manifest().clone();
    let second_manifest = second.manifest().clone();
    assert_ne!(first_manifest.commitment, second_manifest.commitment);
    let first_delivery = first.into_deliveries();
    let second_delivery = second.into_deliveries();

    let untrusted_path = temp_path("permit-untrusted");
    let mut untrusted = NodeShareStore::open(&untrusted_path, 0, private[0].clone()).unwrap();
    assert!(untrusted
        .ingest(
            first_manifest.clone(),
            first_delivery[0].1.clone(),
            first_delivery[0].2.clone(),
            1_900_000_000,
        )
        .is_err());

    let path = temp_path("permit-reuse");
    let mut store = NodeShareStore::open(&path, 0, private[0].clone()).unwrap();
    store
        .pin_reservation_trust([99; 32], defmi_id, permit_signer.hybrid_public_key())
        .unwrap();
    assert!(store
        .ingest(
            first_manifest.clone(),
            first_delivery[0].1.clone(),
            first_delivery[0].2.clone(),
            1_900_000_000
        )
        .is_err());
    drop(store);
    let mut store = NodeShareStore::open(&path, 0, private[0].clone()).unwrap();
    store
        .pin_reservation_trust(permit.venue_id, defmi_id, permit_signer.hybrid_public_key())
        .unwrap();
    store
        .ingest(
            first_manifest,
            first_delivery[0].1.clone(),
            first_delivery[0].2.clone(),
            1_900_000_000,
        )
        .unwrap();
    assert!(store
        .ingest(
            second_manifest.clone(),
            second_delivery[0].1.clone(),
            second_delivery[0].2.clone(),
            1_900_000_000,
        )
        .is_err());
    assert_eq!(store.status().unwrap().record_count, 1);
    drop(store);
    let mut store = NodeShareStore::open(&path, 0, private[0].clone()).unwrap();
    assert!(store
        .pin_reservation_trust([99; 32], defmi_id, permit_signer.hybrid_public_key())
        .is_err());
    store
        .pin_reservation_trust(permit.venue_id, defmi_id, permit_signer.hybrid_public_key())
        .unwrap();
    let claims = store.state.reservation_claims.clone();
    store.state.reservation_claims.clear();
    store.persist().unwrap();
    let mut incomplete = NodeShareStore::open(&path, 0, private[0].clone()).unwrap();
    assert!(incomplete
        .pin_reservation_trust(permit.venue_id, defmi_id, permit_signer.hybrid_public_key())
        .is_err());
    assert!(incomplete.reservation_trust.is_none());
    drop(incomplete);
    store.state.reservation_claims = claims;
    store.persist().unwrap();
    store.prune_expired(2_000_000_002).unwrap();
    drop(store);
    let mut reopened = NodeShareStore::open(&path, 0, private[0].clone()).unwrap();
    reopened
        .pin_reservation_trust(permit.venue_id, defmi_id, permit_signer.hybrid_public_key())
        .unwrap();
    // Native authority shares survive deadline until the node itself has
    // observed canonical release; pruning cannot bypass that requirement.
    assert_eq!(reopened.status().unwrap().record_count, 1);
    assert!(reopened
        .ingest(
            second_manifest,
            second_delivery[0].1.clone(),
            second_delivery[0].2.clone(),
            1_900_000_000
        )
        .is_err());
    let _ = fs::remove_dir_all(untrusted_path.parent().unwrap());
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn node_builds_only_its_fixed_party_input_from_commitments() {
    let (private, public) = keyset();
    let signer = SigningKey::generate(&mut rand::rngs::OsRng);
    let first = EdgeOrderBundle::create(
        &order(100, 60, 6),
        [7; 32],
        [8; 32],
        &signer,
        &public,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let second = EdgeOrderBundle::create(
        &order(101, 40, 9),
        [10; 32],
        [11; 32],
        &signer,
        &public,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let first_manifest = first.manifest().clone();
    let second_manifest = second.manifest().clone();
    let first_deliveries = first.into_deliveries();
    let second_deliveries = second.into_deliveries();
    let first_delivery = first_deliveries[0].1.clone();
    let first_key_delivery = first_deliveries[0].2.clone();
    let second_delivery = second_deliveries[0].1.clone();
    let second_key_delivery = second_deliveries[0].2.clone();
    let path = temp_path("round");
    let mut store = NodeShareStore::open(&path, 0, private[0].clone()).unwrap();
    store
        .ingest(
            first_manifest.clone(),
            first_delivery,
            first_key_delivery,
            1_900_000_000,
        )
        .unwrap();
    store
        .ingest(
            second_manifest.clone(),
            second_delivery,
            second_key_delivery,
            1_900_000_000,
        )
        .unwrap();
    let prepared = store
        .prepare_round(
            "JGB10Y-JPY",
            &[first_manifest.commitment],
            second_manifest.commitment,
            1_900_000_000,
        )
        .unwrap();
    assert_eq!(prepared.party(), 0);
    let input_path = path.parent().unwrap().join("Input-P0-0");
    prepared.write_exclusive(&input_path).unwrap();
    let text = fs::read_to_string(&input_path).unwrap();
    assert_eq!(text.split_whitespace().count(), PRIVATE_BOOK_WIRES);
    assert!(!text.contains("JGB10Y-JPY"));
    assert!(!text.contains(&first_manifest.commitment.hex()));
    assert!(prepared.write_exclusive(&input_path).is_err());
    assert!(store
        .prepare_round(
            "USD-JPY",
            &[first_manifest.commitment],
            second_manifest.commitment,
            1_900_000_000,
        )
        .is_err());
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn corrupted_store_and_expired_records_fail_closed() {
    let (private, public) = keyset();
    let signer = SigningKey::generate(&mut rand::rngs::OsRng);
    let bundle = EdgeOrderBundle::create(
        &order(100, 40, 12),
        [13; 32],
        [14; 32],
        &signer,
        &public,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let manifest = bundle.manifest().clone();
    let deliveries = bundle.into_deliveries();
    let delivery = deliveries[0].1.clone();
    let key_delivery = deliveries[0].2.clone();
    let path = temp_path("corrupt");
    let key_raw = private[0].raw_private_key().unwrap();
    let mut store = NodeShareStore::open(&path, 0, private[0].clone()).unwrap();
    store
        .ingest(manifest, delivery, key_delivery, 1_900_000_000)
        .unwrap();
    assert_eq!(store.prune_expired(2_000_000_001).unwrap(), 1);
    drop(store);
    let mut bytes = fs::read(&path).unwrap();
    bytes[20] ^= 1;
    fs::write(&path, bytes).unwrap();
    assert!(NodeShareStore::open(&path, 0, NodeDecryptionKey::from_raw(key_raw).unwrap()).is_err());
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn capability_key_share_is_released_only_after_an_authorized_completed_round() {
    let (private, public) = keyset();
    let participant = SigningKey::generate(&mut rand::rngs::OsRng);
    let coordinator = SigningKey::generate(&mut rand::rngs::OsRng);
    let resting_order = order(100, 40, 31);
    let resting_bundle = EdgeOrderBundle::create(
        &resting_order,
        [32; 32],
        [33; 32],
        &participant,
        &public,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let resting_manifest = resting_bundle.manifest().clone();
    let resting_deliveries = resting_bundle.into_deliveries();
    let path = temp_path("capability-release");
    let mut store = NodeShareStore::open(&path, 0, private[0].clone()).unwrap();
    store
        .ingest(
            resting_manifest.clone(),
            resting_deliveries[0].1.clone(),
            resting_deliveries[0].2.clone(),
            1_900_000_000,
        )
        .unwrap();

    let mut committee = OrderingCommittee::deterministic_for_demo().unwrap();
    let resting_certificate = committee
        .certify(
            "JGB10Y-JPY",
            resting_manifest.commitment,
            1_900_000_100,
            1_900_000_000,
        )
        .unwrap();
    let resting_plan = executor::RoundPlan::sign(
        resting_certificate,
        vec![],
        1_900_000_000,
        1_900_000_100,
        &coordinator,
    )
    .unwrap();
    assert!(store
        .release_capability_key_share(&resting_plan, resting_manifest.commitment, 1_900_000_000,)
        .is_err());

    let resting_result = MpcBatchResult {
        slots: vec![
            MpcSlotResult {
                matched: false,
                trade_price: 0,
                trade_quantity: 0,
            };
            MAX_MATCH_SLOTS
        ],
        arriving_remaining: 40,
        public_levels: None,
    };
    let resting_output = public_output_digest(&resting_result);
    let resting_generation = store.status().unwrap().generation;
    store
        .record_completed_round(
            executor::NodeExecutionReceipt {
                version: 2,
                party: 0,
                round_id: resting_plan.round_id,
                generation: resting_generation,
                round_commitment: [34; 32],
                program_sha256: [35; 32],
                artifact_sha256: [36; 32],
                private_parent_digest: [37; 32],
                private_state_sha256: [40; 32],
                public_output_sha256: resting_output,
                result: resting_result,
                execution_ms: 1,
                depth_attestation: None,
                signer: [38; 32],
                signature: vec![39; 64],
            }
            .signed_fixture(&oclob_core::application_crypto::SigningKey::from_bytes(
                &[201; 64],
            )),
        )
        .unwrap();
    let (released, output) = store
        .release_capability_key_share(&resting_plan, resting_manifest.commitment, 1_900_000_000)
        .unwrap();
    released
        .verify(&resting_manifest, 0, 1_900_000_000)
        .unwrap();
    assert_eq!(output, resting_output);

    let ioc = ioc_order(99, 20, 40);
    let ioc_bundle = EdgeOrderBundle::create(
        &ioc,
        [41; 32],
        [42; 32],
        &participant,
        &public,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let ioc_manifest = ioc_bundle.manifest().clone();
    let ioc_deliveries = ioc_bundle.into_deliveries();
    store
        .ingest(
            ioc_manifest.clone(),
            ioc_deliveries[0].1.clone(),
            ioc_deliveries[0].2.clone(),
            1_900_000_000,
        )
        .unwrap();
    let mut ioc_committee = OrderingCommittee::deterministic_for_demo().unwrap();
    let ioc_certificate = ioc_committee
        .certify(
            "JGB10Y-JPY",
            ioc_manifest.commitment,
            1_900_000_100,
            1_900_000_000,
        )
        .unwrap();
    let ioc_plan = executor::RoundPlan::sign(
        ioc_certificate,
        vec![resting_manifest.commitment],
        1_900_000_000,
        1_900_000_100,
        &coordinator,
    )
    .unwrap();
    let ioc_result = MpcBatchResult {
        slots: vec![
            MpcSlotResult {
                matched: false,
                trade_price: 0,
                trade_quantity: 0,
            };
            MAX_MATCH_SLOTS
        ],
        arriving_remaining: 0,
        public_levels: None,
    };
    let ioc_output = public_output_digest(&ioc_result);
    let ioc_generation = store.status().unwrap().generation;
    store
        .record_completed_round(
            executor::NodeExecutionReceipt {
                version: 2,
                party: 0,
                round_id: ioc_plan.round_id,
                generation: ioc_generation,
                round_commitment: [43; 32],
                program_sha256: [44; 32],
                artifact_sha256: [45; 32],
                private_parent_digest: [46; 32],
                private_state_sha256: [49; 32],
                public_output_sha256: ioc_output,
                result: ioc_result,
                execution_ms: 1,
                depth_attestation: None,
                signer: [47; 32],
                signature: vec![48; 64],
            }
            .signed_fixture(&oclob_core::application_crypto::SigningKey::from_bytes(
                &[201; 64],
            )),
        )
        .unwrap();
    assert!(store
        .release_capability_key_share(&ioc_plan, ioc_manifest.commitment, 1_900_000_000,)
        .is_err());
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn ordering_vote_and_certificate_chain_survive_restart() {
    let (private, public) = keyset();
    let signer = SigningKey::generate(&mut rand::rngs::OsRng);
    let first = EdgeOrderBundle::create(
        &order(100, 60, 21),
        [22; 32],
        [23; 32],
        &signer,
        &public,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let second = EdgeOrderBundle::create(
        &order(101, 40, 24),
        [25; 32],
        [26; 32],
        &signer,
        &public,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let first_manifest = first.manifest().clone();
    let second_manifest = second.manifest().clone();
    let first_deliveries = first.into_deliveries();
    let second_deliveries = second.into_deliveries();
    let first_delivery = first_deliveries[0].1.clone();
    let first_key_delivery = first_deliveries[0].2.clone();
    let second_delivery = second_deliveries[0].1.clone();
    let second_key_delivery = second_deliveries[0].2.clone();
    let path = temp_path("ordering");
    let key_raw = private[0].raw_private_key().unwrap();
    let mut store = NodeShareStore::open(&path, 0, private[0].clone()).unwrap();
    store
        .ingest(
            first_manifest.clone(),
            first_delivery,
            first_key_delivery,
            1_900_000_000,
        )
        .unwrap();
    store
        .ingest(
            second_manifest.clone(),
            second_delivery,
            second_key_delivery,
            1_900_000_000,
        )
        .unwrap();
    let mut committee = OrderingCommittee::deterministic_for_demo().unwrap();
    let first_certificate = committee
        .certify(
            "JGB10Y-JPY",
            first_manifest.commitment,
            1_900_000_100,
            1_900_000_000,
        )
        .unwrap();
    store
        .record_order_vote(
            "JGB10Y-JPY",
            1,
            first_manifest.commitment,
            [0; 32],
            1_900_000_100,
            1_900_000_000,
        )
        .unwrap();
    assert!(store
        .record_order_vote(
            "JGB10Y-JPY",
            1,
            second_manifest.commitment,
            [0; 32],
            1_900_000_100,
            1_900_000_000,
        )
        .is_err());
    store
        .accept_order_certificate(
            &first_certificate,
            committee.policy(),
            &committee.verifying_keys(),
            1_900_000_000,
        )
        .unwrap();
    let first_head = first_certificate.digest();
    assert_eq!(store.status().unwrap().ordering_sequence, 1);
    assert_eq!(store.status().unwrap().ordering_head, first_head);
    drop(store);

    let mut reopened =
        NodeShareStore::open(&path, 0, NodeDecryptionKey::from_raw(key_raw).unwrap()).unwrap();
    assert_eq!(reopened.status().unwrap().ordering_head, first_head);
    let second_certificate = committee
        .certify(
            "JGB10Y-JPY",
            second_manifest.commitment,
            1_900_000_100,
            1_900_000_000,
        )
        .unwrap();
    reopened
        .record_order_vote(
            "JGB10Y-JPY",
            2,
            second_manifest.commitment,
            first_head,
            1_900_000_100,
            1_900_000_000,
        )
        .unwrap();
    reopened
        .accept_order_certificate(
            &second_certificate,
            committee.policy(),
            &committee.verifying_keys(),
            1_900_000_000,
        )
        .unwrap();
    assert_eq!(reopened.status().unwrap().ordering_sequence, 2);
    assert_eq!(
        reopened.status().unwrap().ordering_head,
        second_certificate.digest()
    );
    let _ = fs::remove_dir_all(path.parent().unwrap());
}
