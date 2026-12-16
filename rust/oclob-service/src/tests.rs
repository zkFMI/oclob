
use super::*;
use oclob_core::application_crypto::SigningKey;
use oclob_core::{authorize_order, Side, TimeInForce};
use oclob_dekyx::deterministic_demo_environment;
use rand::rngs::OsRng;
use std::fs;

fn queue_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "oclob-service-{}-{}-{}",
        label,
        std::process::id(),
        u64::from_le_bytes(rand::random())
    ))
}

#[test]
fn queue_is_encrypted_idempotent_and_waits_for_mpc() {
    let root = queue_path("encrypted-queue");
    let path = root.join("outbox.bin");
    let (_verifier, issuer) = deterministic_demo_environment("JGB10Y-JPY").unwrap();
    let wallet = issuer
        .issue_wallet(11, b"queue-wallet", &mut OsRng)
        .unwrap();
    let order = SecretOrder::new_with_dekyx_nullifier(
        "JGB10Y-JPY",
        Side::Buy,
        101,
        40,
        TimeInForce::ImmediateOrCancel,
        2_000,
        [11; 32],
        wallet.subject_nullifier(),
        [12; 32],
        [13; 32],
    )
    .unwrap();
    let authority = authorize_order(&order, 2_100, &SigningKey::from_bytes(&[41; 64])).unwrap();
    let evidence = wallet
        .present(order.commitment().0, [14; 32], 2_000, &mut OsRng)
        .unwrap();
    let queue =
        DurableOclobQueue::open(&path, b"correct horse battery staple", "defmi-test", 16, 1)
            .unwrap();
    let first = queue.enqueue(&order, &authority, &evidence, 1_000).unwrap();
    let duplicate = queue.enqueue(&order, &authority, &evidence, 1_001).unwrap();
    assert!(!first.already_present);
    assert!(duplicate.already_present);
    assert_eq!(first.sequence, duplicate.sequence);
    assert_eq!(queue.summaries().unwrap().len(), 1);
    assert!(matches!(
        queue.pump_cover_slot(
            &mut OclobService::new(
                "JGB10Y-JPY",
                std::env::var("MP_SPDZ_ROOT").unwrap_or_else(|_| "/opt/MP-SPDZ".into()),
                deterministic_demo_environment("JGB10Y-JPY").unwrap().0,
            )
            .unwrap(),
            1_002,
            false,
            1,
        ),
        Ok(QueueWorkerResult::DummyCover { .. })
    ));

    let stored = fs::read(&path).unwrap();
    assert!(!stored
        .windows(b"JGB10Y-JPY".len())
        .any(|window| window == b"JGB10Y-JPY"));
    assert!(!stored
        .windows(first.request_id.len())
        .any(|window| window == first.request_id.as_bytes()));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn canonical_preparation_does_not_commit_book_or_balances() {
    let (verifier, issuer) = deterministic_demo_environment("JGB10Y-JPY").unwrap();
    let seller_wallet = issuer
        .issue_wallet(11, b"prepared-seller", &mut OsRng)
        .unwrap();
    let buyer_wallet = issuer
        .issue_wallet(22, b"prepared-buyer", &mut OsRng)
        .unwrap();
    let mut service = OclobService::new(
        "JGB10Y-JPY",
        std::env::var("MP_SPDZ_ROOT").unwrap_or_else(|_| "/opt/MP-SPDZ".into()),
        verifier,
    )
    .unwrap();
    let (seller, buyer) = service.demo_participant_handles();
    let maker = SecretOrder::new_with_dekyx_nullifier(
        "JGB10Y-JPY",
        Side::Sell,
        100,
        100,
        TimeInForce::GoodTilCancelled,
        2_000,
        seller,
        seller_wallet.subject_nullifier(),
        [31; 32],
        [41; 32],
    )
    .unwrap();
    let maker_authority =
        authorize_order(&maker, 2_100, &SigningKey::from_bytes(&[51; 64])).unwrap();
    let maker_evidence = seller_wallet
        .present(maker.commitment().0, [61; 32], 2_000, &mut OsRng)
        .unwrap();
    service
        .submit(maker, maker_authority, maker_evidence, 1_000)
        .unwrap();

    let taker = SecretOrder::new_with_dekyx_nullifier(
        "JGB10Y-JPY",
        Side::Buy,
        101,
        40,
        TimeInForce::ImmediateOrCancel,
        2_000,
        buyer,
        buyer_wallet.subject_nullifier(),
        [32; 32],
        [42; 32],
    )
    .unwrap();
    let taker_authority =
        authorize_order(&taker, 2_100, &SigningKey::from_bytes(&[52; 64])).unwrap();
    let taker_evidence = buyer_wallet
        .present(taker.commitment().0, [62; 32], 2_000, &mut OsRng)
        .unwrap();
    let book_before = service.public_book();
    let settlement_before = service.settlement_state();
    let prepared = service
        .prepare_canonical_submit(taker, taker_authority, taker_evidence, 1_001)
        .unwrap();
    assert_eq!(prepared.book_transition().fills.len(), 1);
    assert_eq!(prepared.book_transition().fills[0].price, 100);
    assert_eq!(prepared.book_transition().fills[0].quantity, 40);
    assert_eq!(service.public_book(), book_before);
    assert_eq!(service.settlement_state(), settlement_before);
    drop(prepared);
    assert_eq!(service.public_book(), book_before);
    assert_eq!(service.settlement_state(), settlement_before);
}
