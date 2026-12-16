
use super::*;

fn order(side: Side, price: u64, quantity: u64, tif: TimeInForce, nonce: u8) -> SecretOrder {
    SecretOrder::new(
        "JGB10Y-JPY",
        side,
        price,
        quantity,
        tif,
        2_000,
        [nonce + 10; 32],
        [nonce; 32],
        [nonce + 30; 32],
    )
    .unwrap()
}

#[test]
fn canonical_transition_keeps_the_resting_price_and_remainder() {
    let maker_key = SigningKey::from_bytes(&[41; 64]);
    let taker_key = SigningKey::from_bytes(&[42; 64]);
    let resting = order(Side::Sell, 100, 100, TimeInForce::GoodTilCancelled, 1);
    let arriving = order(Side::Buy, 101, 40, TimeInForce::ImmediateOrCancel, 2);
    let mut book = PrivateBook::new("JGB10Y-JPY").unwrap();
    book.insert_resting(
        resting.clone(),
        authorize_order(&resting, 2_100, &maker_key).unwrap(),
        1,
        1_000,
    )
    .unwrap();
    let result = book.expected_result(&arriving);
    let transition = book
        .apply_mpc_result(
            arriving.clone(),
            authorize_order(&arriving, 2_100, &taker_key).unwrap(),
            2,
            1_000,
            result,
        )
        .unwrap();
    assert_eq!(transition.fill.unwrap().price, 100);
    assert_eq!(transition.public_after.levels[0].quantity, 60);
}

#[test]
fn private_wire_round_trips_but_rejects_trailing_or_changed_bytes() {
    let original = order(Side::Buy, 101, 40, TimeInForce::ImmediateOrCancel, 2);
    let wire = original.to_secret_wire();
    let decoded = SecretOrder::from_secret_wire(&wire).unwrap();
    assert_eq!(decoded.commitment(), original.commitment());
    assert_eq!(decoded.participant_handle(), original.participant_handle());
    assert_eq!(decoded.dekyx_nullifier(), original.dekyx_nullifier());

    let mut trailing = wire.clone();
    trailing.push(0);
    assert!(SecretOrder::from_secret_wire(&trailing).is_err());

    let mut changed_version = wire;
    changed_version[16] = 2;
    assert!(matches!(
        SecretOrder::from_secret_wire(&changed_version),
        Err(OrderError::Invalid(
            "secret order wire version is unsupported"
        ))
    ));
}

#[test]
fn batch_uses_better_price_before_earlier_worse_price() {
    let maker_key = SigningKey::from_bytes(&[41; 64]);
    let taker_key = SigningKey::from_bytes(&[42; 64]);
    let worse = order(Side::Sell, 101, 100, TimeInForce::GoodTilCancelled, 3);
    let better = order(Side::Sell, 100, 100, TimeInForce::GoodTilCancelled, 4);
    let arriving = order(Side::Buy, 101, 150, TimeInForce::ImmediateOrCancel, 5);
    let mut book = PrivateBook::new("JGB10Y-JPY").unwrap();
    for (sequence, resting) in [(1, worse), (2, better)] {
        book.insert_resting(
            resting.clone(),
            authorize_order(&resting, 2_100, &maker_key).unwrap(),
            sequence,
            1_000,
        )
        .unwrap();
    }
    let batch = book.private_match_batch(&arriving, 1_000).unwrap();
    assert_eq!(batch.resting[0].price, 100);
    assert_eq!(batch.resting[1].price, 101);
    let transition = book
        .apply_mpc_batch_result(
            arriving.clone(),
            authorize_order(&arriving, 2_100, &taker_key).unwrap(),
            3,
            1_000,
            expected_batch(&batch),
        )
        .unwrap();
    assert_eq!(transition.fills.len(), 2);
    assert_eq!(transition.fills[0].price, 100);
    assert_eq!(transition.fills[0].quantity, 100);
    assert_eq!(transition.fills[1].price, 101);
    assert_eq!(transition.fills[1].quantity, 50);
}

#[test]
fn same_price_keeps_certificate_order() {
    let maker_key = SigningKey::from_bytes(&[41; 64]);
    let first = order(Side::Sell, 100, 10, TimeInForce::GoodTilCancelled, 6);
    let second = order(Side::Sell, 100, 10, TimeInForce::GoodTilCancelled, 7);
    let arriving = order(Side::Buy, 100, 15, TimeInForce::ImmediateOrCancel, 8);
    let mut book = PrivateBook::new("JGB10Y-JPY").unwrap();
    for (sequence, resting) in [(1, first.clone()), (2, second.clone())] {
        book.insert_resting(
            resting.clone(),
            authorize_order(&resting, 2_100, &maker_key).unwrap(),
            sequence,
            1_000,
        )
        .unwrap();
    }
    let batch = book.private_match_batch(&arriving, 1_000).unwrap();
    assert_eq!(batch.resting[0].commitment, first.commitment());
    assert_eq!(batch.resting[1].commitment, second.commitment());
}

#[test]
fn gtc_non_cross_rests_while_ioc_non_cross_does_not() {
    let maker_key = SigningKey::from_bytes(&[41; 64]);
    let buyer_key = SigningKey::from_bytes(&[42; 64]);
    let ask = order(Side::Sell, 110, 10, TimeInForce::GoodTilCancelled, 9);
    let gtc = order(Side::Buy, 100, 5, TimeInForce::GoodTilCancelled, 10);
    let mut book = PrivateBook::new("JGB10Y-JPY").unwrap();
    book.insert_resting(
        ask.clone(),
        authorize_order(&ask, 2_100, &maker_key).unwrap(),
        1,
        1_000,
    )
    .unwrap();
    let batch = book.private_match_batch(&gtc, 1_000).unwrap();
    let transition = book
        .apply_mpc_batch_result(
            gtc.clone(),
            authorize_order(&gtc, 2_100, &buyer_key).unwrap(),
            2,
            1_000,
            expected_batch(&batch),
        )
        .unwrap();
    assert!(transition.fills.is_empty());
    assert!(transition
        .public_after
        .levels
        .iter()
        .any(|level| level.side == Side::Buy && level.quantity == 5));

    let ioc = order(Side::Buy, 100, 7, TimeInForce::ImmediateOrCancel, 12);
    let batch = book.private_match_batch(&ioc, 1_000).unwrap();
    let result = expected_batch(&batch);
    assert_eq!(result.arriving_remaining, 0);
    let transition = book
        .apply_mpc_batch_result(
            ioc.clone(),
            authorize_order(&ioc, 2_100, &buyer_key).unwrap(),
            3,
            1_000,
            result,
        )
        .unwrap();
    assert_eq!(transition.arriving_remaining, 0);
    assert_eq!(
        transition
            .public_after
            .levels
            .iter()
            .filter(|level| level.side == Side::Buy)
            .map(|level| level.quantity)
            .sum::<u64>(),
        5
    );
}

#[test]
fn tick_lot_fee_and_reservation_rules_fail_closed() {
    let handle = [21; 32];
    let controls = OrderControls {
        order_id: [1; 32],
        ephemeral_public_key: [2; 32],
        dekyx_nullifier: [3; 32],
        reservation_id: [4; 32],
        reservation_limit: 1_025,
        minimum_lot: 5,
        max_fee: 5,
        cancellation_secret_digest: [5; 32],
    };
    let valid = SecretOrder::new_with_controls(
        "JGB10Y-JPY",
        Side::Buy,
        102,
        10,
        TimeInForce::GoodTilCancelled,
        2_000,
        handle,
        [6; 32],
        [7; 32],
        controls,
    )
    .unwrap();
    assert_eq!(
        valid.validate_market_rules(MarketRules {
            tick_size: 5,
            lot_size: 5,
            maximum_fee: 5,
            max_match_slots: MAX_MATCH_SLOTS,
        }),
        Err(OrderError::Invalid(
            "order violates tick, lot, or fee rules"
        ))
    );
    assert_eq!(
        valid.validate_market_rules(MarketRules {
            tick_size: 1,
            lot_size: 10,
            maximum_fee: 4,
            max_match_slots: MAX_MATCH_SLOTS,
        }),
        Err(OrderError::Invalid(
            "order violates tick, lot, or fee rules"
        ))
    );
}

#[test]
fn changed_mpc_result_cannot_mutate_the_book() {
    let maker_key = SigningKey::from_bytes(&[41; 64]);
    let taker_key = SigningKey::from_bytes(&[42; 64]);
    let resting = order(Side::Sell, 100, 10, TimeInForce::GoodTilCancelled, 13);
    let arriving = order(Side::Buy, 100, 5, TimeInForce::ImmediateOrCancel, 14);
    let mut book = PrivateBook::new("JGB10Y-JPY").unwrap();
    book.insert_resting(
        resting.clone(),
        authorize_order(&resting, 2_100, &maker_key).unwrap(),
        1,
        1_000,
    )
    .unwrap();
    let before = book.public_snapshot();
    let batch = book.private_match_batch(&arriving, 1_000).unwrap();
    let mut forged = expected_batch(&batch);
    forged.slots[0].trade_quantity = 6;
    assert_eq!(
        book.apply_mpc_batch_result(
            arriving.clone(),
            authorize_order(&arriving, 2_100, &taker_key).unwrap(),
            2,
            1_000,
            forged,
        ),
        Err(OrderError::InvalidMpcResult)
    );
    assert_eq!(book.public_snapshot(), before);
}

#[test]
fn cancellation_competes_in_sequence_and_needs_the_committed_secret() {
    let maker_key = SigningKey::from_bytes(&[41; 64]);
    let resting = order(Side::Sell, 100, 10, TimeInForce::GoodTilCancelled, 11);
    let mut book = PrivateBook::new("JGB10Y-JPY").unwrap();
    book.insert_resting(
        resting.clone(),
        authorize_order(&resting, 2_100, &maker_key).unwrap(),
        1,
        1_000,
    )
    .unwrap();
    let wrong =
        SecretCancellation::new(resting.commitment(), [99; 32], [12; 32], [13; 32]).unwrap();
    assert_eq!(
        book.apply_cancellation(&wrong, 2),
        Err(OrderError::InvalidCancellation)
    );
    let valid = SecretCancellation::new(
        resting.commitment(),
        resting.cancellation_secret(),
        [12; 32],
        [13; 32],
    )
    .unwrap();
    let transition = book.apply_cancellation(&valid, 2).unwrap();
    assert_eq!(transition.released_quantity, 10);
    assert!(transition.public_after.levels.is_empty());
}

#[test]
fn expiry_is_a_canonical_ordered_state_transition() {
    let maker_key = SigningKey::from_bytes(&[41; 64]);
    let expired = order(Side::Sell, 100, 10, TimeInForce::GoodTilCancelled, 15);
    let live = SecretOrder::new(
        "JGB10Y-JPY",
        Side::Sell,
        101,
        20,
        TimeInForce::GoodTilCancelled,
        3_000,
        [25; 32],
        [16; 32],
        [46; 32],
    )
    .unwrap();
    let mut book = PrivateBook::new("JGB10Y-JPY").unwrap();
    for (sequence, resting) in [(1, expired.clone()), (2, live.clone())] {
        book.insert_resting(
            resting.clone(),
            authorize_order(&resting, 3_100, &maker_key).unwrap(),
            sequence,
            1_000,
        )
        .unwrap();
    }
    let targets = book.expired_commitments(2_001);
    assert_eq!(targets, vec![expired.commitment()]);
    let command = expiry_commitment("JGB10Y-JPY", 2_001, &targets);
    let transition = book.apply_expiry(2_001, command, 3).unwrap();
    assert_eq!(transition.released_quantity, 10);
    assert_eq!(transition.expired_orders, targets);
    assert_eq!(transition.public_after.levels.len(), 1);
    assert_eq!(transition.public_after.levels[0].price, 101);
    assert_eq!(
        book.apply_expiry(2_001, command, 4),
        Err(OrderError::Replay)
    );
}
