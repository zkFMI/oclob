
use super::*;

#[test]
fn real_mpc_prioritizes_secret_prices_then_original_time_in_both_directions() {
    use oclob_core::Side::{Buy, Sell};
    let root = std::env::var("MP_SPDZ_ROOT")
        .expect("real MPC regression requires the approved remote Docker image");
    let mut runner = MpcRunner::compile(root).unwrap();
    let cases = vec![
        (vec![(Sell, 101, 60), (Sell, 100, 60)], Buy, 101, 90, false),
        (vec![(Buy, 100, 60), (Buy, 101, 60)], Sell, 100, 90, false),
        (vec![(Sell, 100, 60), (Sell, 100, 60)], Buy, 101, 90, false),
        (vec![(Buy, 101, 60), (Buy, 101, 60)], Sell, 100, 90, false),
        (
            vec![
                (Sell, 99, 50),
                (Buy, 101, 20),
                (Sell, 105, 80),
                (Buy, 100, 10),
            ],
            Sell,
            100,
            25,
            false,
        ),
        (
            vec![(Buy, 105, 60), (Sell, 103, 60), (Sell, 100, 0)],
            Buy,
            101,
            90,
            true,
        ),
        (vec![(Sell, 100, 60)], Buy, 101, 90, true),
        (vec![(Sell, 100, 60)], Buy, 101, 90, false),
        (vec![], Buy, 101, 90, true),
        (
            vec![
                (Sell, 105, 10),
                (Sell, 100, 10),
                (Sell, 102, 10),
                (Sell, 103, 10),
                (Sell, 101, 10),
                (Sell, 100, 10),
                (Sell, 107, 10),
                (Sell, 104, 10),
            ],
            Buy,
            104,
            35,
            false,
        ),
    ];
    for (values, side, limit, quantity, can_rest) in cases {
        let input = PrivateMatchBatch {
            resting: values
                .iter()
                .enumerate()
                .map(|(i, (side, price, quantity))| PrivateRestingInput {
                    commitment: OrderCommitment([i as u8 + 1; 32]),
                    side: *side,
                    price: *price,
                    quantity: *quantity,
                })
                .collect(),
            arriving_side: side,
            arriving_price: limit,
            arriving_quantity: quantity,
            arriving_can_rest: can_rest,
        };
        // Independent, clear unit oracle: stable price sorting followed by
        // ordinary greedy matching, not the circuit's pairwise formula.
        let mut priority = values
            .iter()
            .enumerate()
            .filter(|(_, v)| {
                v.0 != side
                    && v.2 > 0
                    && if side == Buy {
                        v.1 <= limit
                    } else {
                        v.1 >= limit
                    }
            })
            .collect::<Vec<_>>();
        priority.sort_by(|(i, a), (j, b)| {
            if side == Buy {
                a.1.cmp(&b.1).then(i.cmp(j))
            } else {
                b.1.cmp(&a.1).then(i.cmp(j))
            }
        });
        let mut expected = vec![
            MpcSlotResult {
                matched: false,
                trade_price: 0,
                trade_quantity: 0
            };
            values.len()
        ];
        let mut remaining = quantity;
        for (slot, (_, price, available)) in priority {
            let fill = remaining.min(*available);
            remaining -= fill;
            if fill > 0 {
                expected[slot] = MpcSlotResult {
                    matched: true,
                    trade_price: *price,
                    trade_quantity: fill,
                };
            }
        }
        let actual = runner.execute_batch(&input).unwrap();
        assert!(actual.all_parties_agreed);
        let mut depth = std::collections::BTreeMap::<(u8, u64), u64>::new();
        for ((side, price, quantity), fill) in values.iter().zip(&expected) {
            if *quantity > fill.trade_quantity {
                *depth.entry((side.wire(), *price)).or_default() += quantity - fill.trade_quantity;
            }
        }
        if can_rest && remaining > 0 {
            *depth.entry((side.wire(), limit)).or_default() += remaining;
        }
        let mut levels = depth
            .into_iter()
            .map(|((side, price), quantity)| oclob_core::MpcPriceLevel {
                side: if side == 0 { Buy } else { Sell },
                price,
                quantity,
            })
            .collect::<Vec<_>>();
        levels.sort_by_key(|v| {
            (
                v.side.wire(),
                if v.side == Buy {
                    u64::MAX - v.price
                } else {
                    v.price
                },
            )
        });
        assert_eq!(
            actual.result,
            MpcBatchResult {
                slots: expected,
                arriving_remaining: if can_rest { remaining } else { 0 },
                public_levels: Some(levels),
            }
        );
    }
}

#[test]
fn generated_program_has_no_public_order_input() {
    let source = matching_program().unwrap();
    assert_eq!(source.matches("sint.get_input_from").count(), 1);
    assert!(!source.contains("public_input"));
    assert!(!source.contains("malicious"));
    assert!(!source.contains("SLOT_0_REMAINING"));
    assert!(source.contains("published_remaining"));
    assert!(source.contains("sint.write_to_file(private_book_wires + settlement_proof_wires)"));
    let service = matching_service_program().unwrap();
    assert!(service.contains("@do_while\ndef _():\n    control = sint.get_input_from(0)\n"));
    assert!(service.ends_with(&format!(
        "    print_ln('{ROUND_END_MARKER}')\n    return regint(control.reveal())\n"
    )));
    let (header, body) = matching_program_parts().unwrap();
    assert_eq!(source, format!("{header}{body}"));
    // Every body line sits inside the loop body.
    let loop_start = service.find("def _():").unwrap();
    for line in service[loop_start..].lines().skip(1) {
        assert!(line.is_empty() || line.starts_with("    "), "{line}");
    }
    assert!(!service.contains("write_to_file"));
    assert!(service.contains("    # Persistence is kept by the single-shot form only.\n"));
    assert!(source.contains("resting_remaining_0"));
    assert!(source.contains("maker_pool_remainder_0"));
    assert!(source.contains("matched_0 * resting_handle_0"));
    assert_eq!(PRIVATE_BOOK_WIRES, 72);
    assert_eq!(SETTLEMENT_PROOF_WIRES_PER_FILL, 616);
    assert_eq!(PERSISTENCE_WIRES, 5_000);
}

#[test]
fn compatibility_input_matches_eight_wire_order_schema() {
    let input = PrivateMatchBatch {
        resting: vec![PrivateRestingInput {
            commitment: OrderCommitment([1; 32]),
            side: oclob_core::Side::Sell,
            price: 100,
            quantity: 60,
        }],
        arriving_side: oclob_core::Side::Buy,
        arriving_price: 101,
        arriving_quantity: 40,
        arriving_can_rest: false,
    };
    let values = compatibility_private_values(&input).unwrap();
    assert_eq!(values.len(), PRIVATE_BOOK_WIRES);
    assert_eq!(values[5], 60);
    assert_eq!(values[MAX_MATCH_SLOTS * PRIVATE_ORDER_WIRES + 5], 4_040);
}
