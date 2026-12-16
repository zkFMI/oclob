
use super::*;
use oclob_core::application_crypto::SigningKey;
use oclob_core::{OrderCommitment, PublicFill};
use oclob_ordering::OrderingCommittee;
use oclob_proofs::{
    public_fills_digest, TransitionProof, TransitionStatement, VerifiedTransitionProof,
};

fn buy(handle: Digest32, nonce: u8, price: u64) -> SecretOrder {
    SecretOrder::new(
        "JGB10Y-JPY",
        Side::Buy,
        price,
        1,
        TimeInForce::GoodTilCancelled,
        2_000,
        handle,
        [nonce; 32],
        [nonce.saturating_add(40); 32],
    )
    .unwrap()
}

fn sell(handle: Digest32, nonce: u8, quantity: u64, price: u64) -> SecretOrder {
    SecretOrder::new(
        "JGB10Y-JPY",
        Side::Sell,
        price,
        quantity,
        TimeInForce::GoodTilCancelled,
        2_000,
        handle,
        [nonce; 32],
        [nonce.saturating_add(40); 32],
    )
    .unwrap()
}

fn engine() -> SettlementEngine {
    let mut engine = SettlementEngine::new(&mut OsRng).unwrap();
    let (first, second) = engine.demo_participant_handles();
    let first_probe = buy(first, 240, 1);
    let second_probe = buy(second, 241, 1);
    engine
        .bind_eligible_participant(first, first_probe.dekyx_nullifier())
        .unwrap();
    engine
        .bind_eligible_participant(second, second_probe.dekyx_nullifier())
        .unwrap();
    engine
}

fn transition(fills: &[PublicFill]) -> VerifiedTransitionProof {
    let committee = OrderingCommittee::deterministic_for_demo().unwrap();
    let proof = TransitionProof::attest(
        TransitionStatement {
            market_id: "JGB10Y-JPY".into(),
            sequence: 3,
            order_certificate_digest: [1; 32],
            eligibility_proof_digest: [9; 32],
            private_before_root: [2; 32],
            private_after_root: [3; 32],
            public_before_root: [4; 32],
            public_after_root: [5; 32],
            mpc_program_digest: [6; 32],
            mpc_output_digest: [7; 32],
            fill_digest: public_fills_digest(fills),
        },
        &committee.transition_signers(),
        committee.policy(),
    )
    .unwrap();
    proof
        .into_verified(&committee.verifying_keys(), committee.policy())
        .unwrap()
}

fn rogue_transition(fills: &[PublicFill]) -> VerifiedTransitionProof {
    let policy = CommitteePolicy::seven_node();
    let signing_keys = (1_u16..=7)
        .map(|node_id| {
            (
                node_id,
                SigningKey::from_bytes(&[(node_id as u8).saturating_add(40); 64]),
            )
        })
        .collect::<Vec<_>>();
    let signer_refs = signing_keys
        .iter()
        .map(|(node_id, key)| (*node_id, key))
        .collect::<Vec<_>>();
    let verifying_keys = signing_keys
        .iter()
        .map(|(node_id, key)| (*node_id, key.verifying_key()))
        .collect::<BTreeMap<_, _>>();
    let statement = transition(fills).proof().statement.clone();
    TransitionProof::attest(statement, &signer_refs, policy)
        .unwrap()
        .into_verified(&verifying_keys, policy)
        .unwrap()
}

#[test]
fn legal_entity_capacity_spans_multiple_anonymous_orders() {
    let mut engine = engine();
    let (_, buyer) = engine.demo_participant_handles();
    let first = buy(buyer, 1, 60_000_000);
    let second = buy(buyer, 2, 60_000_000);
    engine.reserve_order(&first).unwrap();
    assert!(matches!(
        engine.reserve_order(&second),
        Err(SettlementError::Reservation(_))
    ));
}

#[test]
fn one_order_cannot_reserve_twice() {
    let mut engine = engine();
    let (_, buyer) = engine.demo_participant_handles();
    let order = buy(buyer, 3, 100);
    engine.reserve_order(&order).unwrap();
    assert!(engine.reserve_order(&order).is_err());
}

#[test]
fn collaborative_committee_key_is_fixed_before_canonical_state() {
    let mut engine = engine();
    let pinned = engine.public_key.clone();
    let policy = zkfmi_crypto::test_support::committee(
        sha2::Sha256::digest(pinned.serialize().unwrap()).into(),
    );
    engine
        .pin_collaborative_settlement_committee(pinned.clone(), policy.clone())
        .unwrap();
    engine
        .pin_collaborative_settlement_committee(pinned, policy.clone())
        .unwrap();

    let (_, buyer) = engine.demo_participant_handles();
    engine.reserve_order(&buy(buyer, 4, 100)).unwrap();
    let (_, replacement) = distributed_key_generation(7, 3, &mut OsRng).unwrap();
    assert!(matches!(
        engine.pin_collaborative_settlement_committee(replacement, policy),
        Err(SettlementError::Proof(_))
    ));
}

#[test]
fn reservation_root_binds_exact_edge_commitment() {
    let base = engine();
    let (_, buyer) = base.demo_participant_handles();
    let order = buy(buyer, 5, 100);
    let first_commitment = base
        .key
        .commit_u64(order.settlement_reservation_limit(), &Scalar::from(7_u64));
    let second_commitment = base
        .key
        .commit_u64(order.settlement_reservation_limit(), &Scalar::from(8_u64));
    let mut first = base.clone();
    let mut second = base;
    let first_root = first
        .reserve_order_with_commitment(&order, first_commitment)
        .unwrap()
        .state_root;
    let second_root = second
        .reserve_order_with_commitment(&order, second_commitment)
        .unwrap()
        .state_root;
    assert_ne!(first_root, second_root);
}

#[test]
fn fully_filled_buy_maker_releases_price_improvement() {
    let mut engine = engine();
    let (buyer, seller) = engine.demo_participant_handles();
    let maker = SecretOrder::new(
        "JGB10Y-JPY",
        Side::Buy,
        101,
        10,
        TimeInForce::GoodTilCancelled,
        2_000,
        buyer,
        [14; 32],
        [54; 32],
    )
    .unwrap();
    let arriving = SecretOrder::new(
        "JGB10Y-JPY",
        Side::Sell,
        100,
        10,
        TimeInForce::ImmediateOrCancel,
        2_000,
        seller,
        [15; 32],
        [55; 32],
    )
    .unwrap();
    engine.reserve_order(&maker).unwrap();
    engine.reserve_order(&arriving).unwrap();
    let fills = [PublicFill {
        maker_order: maker.commitment(),
        taker_order: arriving.commitment(),
        price: 100,
        quantity: 10,
    }];
    let receipt = engine
        .settle_batch(&fills, &transition(&fills), &arriving, 0, 1_000)
        .unwrap();
    assert_eq!(receipt.members[0].maker_reservation_remaining, 0);
    assert_eq!(
        engine.participant_portfolio(buyer).unwrap().reserved_cash,
        0
    );
}

#[test]
fn partially_filled_buy_maker_keeps_only_worst_case_remainder() {
    let mut engine = engine();
    let (buyer, seller) = engine.demo_participant_handles();
    let maker = SecretOrder::new(
        "JGB10Y-JPY",
        Side::Buy,
        101,
        10,
        TimeInForce::GoodTilCancelled,
        2_000,
        buyer,
        [16; 32],
        [56; 32],
    )
    .unwrap();
    let arriving = SecretOrder::new(
        "JGB10Y-JPY",
        Side::Sell,
        100,
        4,
        TimeInForce::ImmediateOrCancel,
        2_000,
        seller,
        [17; 32],
        [57; 32],
    )
    .unwrap();
    engine.reserve_order(&maker).unwrap();
    engine.reserve_order(&arriving).unwrap();
    let fills = [PublicFill {
        maker_order: maker.commitment(),
        taker_order: arriving.commitment(),
        price: 100,
        quantity: 4,
    }];
    let receipt = engine
        .settle_batch(&fills, &transition(&fills), &arriving, 0, 1_000)
        .unwrap();
    assert_eq!(receipt.members[0].maker_reservation_remaining, 606);
    assert_eq!(
        engine.participant_portfolio(buyer).unwrap().reserved_cash,
        606
    );
}

#[test]
fn settlement_rejects_non_conserving_or_limit_violating_fills() {
    let mut engine = engine();
    let (buyer, seller) = engine.demo_participant_handles();
    let maker = SecretOrder::new(
        "JGB10Y-JPY",
        Side::Buy,
        101,
        4,
        TimeInForce::GoodTilCancelled,
        2_000,
        buyer,
        [18; 32],
        [58; 32],
    )
    .unwrap();
    let arriving = SecretOrder::new(
        "JGB10Y-JPY",
        Side::Sell,
        100,
        4,
        TimeInForce::ImmediateOrCancel,
        2_000,
        seller,
        [19; 32],
        [59; 32],
    )
    .unwrap();
    engine.reserve_order(&maker).unwrap();
    engine.reserve_order(&arriving).unwrap();
    let short = [PublicFill {
        maker_order: maker.commitment(),
        taker_order: arriving.commitment(),
        price: 100,
        quantity: 3,
    }];
    let before = engine.state_snapshot();
    assert!(matches!(
        engine.settle_batch(&short, &transition(&short), &arriving, 0, 1_000),
        Err(SettlementError::Reservation(_))
    ));
    assert_eq!(engine.state_snapshot(), before);

    let outside_limit = [PublicFill {
        maker_order: maker.commitment(),
        taker_order: arriving.commitment(),
        price: 102,
        quantity: 4,
    }];
    assert!(matches!(
        engine.settle_batch(
            &outside_limit,
            &transition(&outside_limit),
            &arriving,
            0,
            1_000,
        ),
        Err(SettlementError::Reservation(_))
    ));
    assert_eq!(engine.state_snapshot(), before);
}

#[test]
fn two_fills_commit_as_one_canonical_batch() {
    let mut engine = engine();
    let (seller, buyer) = engine.demo_participant_handles();
    let first = sell(seller, 4, 10, 100);
    let second = sell(seller, 5, 10, 101);
    let arriving = SecretOrder::new(
        "JGB10Y-JPY",
        Side::Buy,
        101,
        15,
        TimeInForce::ImmediateOrCancel,
        2_000,
        buyer,
        [6; 32],
        [46; 32],
    )
    .unwrap();
    for order in [&first, &second, &arriving] {
        engine.reserve_order(order).unwrap();
    }
    let fills = [
        PublicFill {
            maker_order: first.commitment(),
            taker_order: arriving.commitment(),
            price: 100,
            quantity: 10,
        },
        PublicFill {
            maker_order: second.commitment(),
            taker_order: arriving.commitment(),
            price: 101,
            quantity: 5,
        },
    ];
    let before = engine.state_snapshot();
    let receipt = engine
        .settle_batch(&fills, &transition(&fills), &arriving, 0, 1_000)
        .unwrap();
    let after = engine.state_snapshot();
    assert_eq!(receipt.members.len(), 2);
    assert_eq!(receipt.members[0].maker_reservation_remaining, 0);
    assert_eq!(receipt.members[1].maker_reservation_remaining, 5);
    assert_eq!(receipt.members[1].taker_reservation_remaining, 0);
    assert_ne!(before.securities_root, after.securities_root);
    assert_ne!(before.cash_root, after.cash_root);
    assert_ne!(before.reservation_root, after.reservation_root);
    assert_eq!(after.height, before.height + 1);
    assert_eq!(receipt.canonical_height, after.height);
    assert!(receipt.replay_rejected);
    assert!(receipt.solvent);
}

#[test]
fn invalid_second_fill_cannot_partially_change_state() {
    let mut engine = engine();
    let (seller, buyer) = engine.demo_participant_handles();
    let resting = sell(seller, 7, 10, 100);
    let arriving = buy(buyer, 8, 100);
    engine.reserve_order(&resting).unwrap();
    engine.reserve_order(&arriving).unwrap();
    let fills = [
        PublicFill {
            maker_order: resting.commitment(),
            taker_order: arriving.commitment(),
            price: 100,
            quantity: 1,
        },
        PublicFill {
            maker_order: OrderCommitment([99; 32]),
            taker_order: arriving.commitment(),
            price: 100,
            quantity: 1,
        },
    ];
    let before = engine.state_snapshot();
    assert!(engine
        .settle_batch(&fills, &transition(&fills), &arriving, 0, 1_000)
        .is_err());
    assert_eq!(engine.state_snapshot(), before);
}

#[test]
fn settlement_rejects_a_valid_quorum_from_an_untrusted_committee() {
    let mut engine = engine();
    let (seller, buyer) = engine.demo_participant_handles();
    let resting = sell(seller, 9, 10, 100);
    let arriving = buy(buyer, 10, 100);
    engine.reserve_order(&resting).unwrap();
    engine.reserve_order(&arriving).unwrap();
    let fills = [PublicFill {
        maker_order: resting.commitment(),
        taker_order: arriving.commitment(),
        price: 100,
        quantity: 1,
    }];
    let before = engine.state_snapshot();
    assert!(matches!(
        engine.settle_batch(&fills, &rogue_transition(&fills), &arriving, 0, 1_000),
        Err(SettlementError::Proof(_))
    ));
    assert_eq!(engine.state_snapshot(), before);
}

#[test]
fn either_participant_can_buy_or_sell_across_successive_batches() {
    let mut engine = engine();
    let (first, second) = engine.demo_participant_handles();

    let first_sale = sell(first, 10, 10, 100);
    let second_purchase = SecretOrder::new(
        "JGB10Y-JPY",
        Side::Buy,
        100,
        10,
        TimeInForce::ImmediateOrCancel,
        2_000,
        second,
        [11; 32],
        [51; 32],
    )
    .unwrap();
    engine.reserve_order(&first_sale).unwrap();
    engine.reserve_order(&second_purchase).unwrap();
    let first_fills = [PublicFill {
        maker_order: first_sale.commitment(),
        taker_order: second_purchase.commitment(),
        price: 100,
        quantity: 10,
    }];
    engine
        .settle_batch(
            &first_fills,
            &transition(&first_fills),
            &second_purchase,
            0,
            1_000,
        )
        .unwrap();

    let first_purchase = SecretOrder::new(
        "JGB10Y-JPY",
        Side::Buy,
        101,
        5,
        TimeInForce::GoodTilCancelled,
        2_000,
        first,
        [12; 32],
        [52; 32],
    )
    .unwrap();
    let second_sale = SecretOrder::new(
        "JGB10Y-JPY",
        Side::Sell,
        101,
        5,
        TimeInForce::ImmediateOrCancel,
        2_000,
        second,
        [13; 32],
        [53; 32],
    )
    .unwrap();
    engine.reserve_order(&first_purchase).unwrap();
    engine.reserve_order(&second_sale).unwrap();
    let before_reverse = engine.state_snapshot();
    let reverse_fills = [PublicFill {
        maker_order: first_purchase.commitment(),
        taker_order: second_sale.commitment(),
        price: 101,
        quantity: 5,
    }];
    let reverse = engine
        .settle_batch(
            &reverse_fills,
            &transition(&reverse_fills),
            &second_sale,
            0,
            1_001,
        )
        .unwrap();
    let after_reverse = engine.state_snapshot();
    assert_eq!(reverse.members.len(), 1);
    assert_eq!(reverse.members[0].maker_reservation_remaining, 0);
    assert_eq!(reverse.members[0].taker_reservation_remaining, 0);
    assert_ne!(
        before_reverse.securities_root,
        after_reverse.securities_root
    );
    assert_ne!(before_reverse.cash_root, after_reverse.cash_root);
    assert_eq!(after_reverse.height, before_reverse.height + 1);
    assert_eq!(reverse.canonical_height, after_reverse.height);
    assert!(reverse.replay_rejected);
    assert!(reverse.solvent);
}
