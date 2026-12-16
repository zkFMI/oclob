use super::*;

pub(super) fn prove_zkpi_ranges<T: ProofPartyRpc>(
    parties: &mut [T],
    job_id: [u8; 32],
    key: &Pedersen,
    handle_evaluations: &[Value],
) -> Result<(ZkpiStatements, ZkpiRangeProofs), String> {
    let evaluation_wires = parties
        .iter_mut()
        .map(|party| call_wire(party, "zkpi_evaluations", job_id, "zkPI evaluation"))
        .collect::<Result<Vec<_>, _>>()?;
    let evaluations = evaluation_wires
        .iter()
        .map(
            |raw| match decode_zkpi(raw).map_err(|error| error.to_string())? {
                ZkpiEnvelope {
                    job_id: wire_job,
                    message: ZkpiMessage::Evaluations(value),
                } if wire_job == job_id => Ok(value),
                _ => Err("proof node returned another zkPI evaluation".into()),
            },
        )
        .collect::<Result<Vec<_>, String>>()?;
    let statements = zkpi_statements(&evaluations, SHAMIR_THRESHOLD)?;
    let relation_wires = parties
        .iter_mut()
        .map(|party| {
            let value = party.call(
                "zkpi_bind",
                json!({
                    "job_id": hex::encode(job_id),
                    "evaluations": wire_array(&evaluation_wires),
                    "maker_handle_evaluations": handle_evaluations,
                }),
            )?;
            public_wire(&value, "zkPI relation")
        })
        .collect::<Result<Vec<_>, String>>()?;
    let relation_evaluations = relation_wires
        .iter()
        .map(
            |raw| match decode_zkpi(raw).map_err(|error| error.to_string())? {
                ZkpiEnvelope {
                    job_id: wire_job,
                    message: ZkpiMessage::RelationEvaluations(value),
                } if wire_job == job_id => Ok(value),
                _ => Err("proof node returned another zkPI relation".into()),
            },
        )
        .collect::<Result<Vec<_>, String>>()?;
    let relations = zkpi_relation_statements(&statements, &relation_evaluations)?;

    let mut seals = Vec::with_capacity(SIGNING_QUORUM.len());
    let mut rounds = Vec::with_capacity(SIGNING_QUORUM.len());
    for party in SIGNING_QUORUM {
        let value =
            parties[party - 1].call("zkpi_round1", json!({"job_id": hex::encode(job_id)}))?;
        let seal = public_wire(
            value
                .get("seal")
                .ok_or_else(|| "proof node omitted zkPI round-one seal".to_owned())?,
            "zkPI round-one seal",
        )?;
        let round = public_wire(
            value
                .get("round")
                .ok_or_else(|| "proof node omitted zkPI round one".to_owned())?,
            "zkPI round one",
        )?;
        seals.push(
            match decode_zkpi(&seal).map_err(|error| error.to_string())? {
                ZkpiEnvelope {
                    job_id: wire_job,
                    message: ZkpiMessage::Round1Seal(value),
                } if wire_job == job_id => value,
                _ => return Err("proof node returned another zkPI seal".into()),
            },
        );
        rounds.push(
            match decode_zkpi(&round).map_err(|error| error.to_string())? {
                ZkpiEnvelope {
                    job_id: wire_job,
                    message: ZkpiMessage::Round1(value),
                } if wire_job == job_id => value,
                _ => return Err("proof node returned another zkPI round".into()),
            },
        );
    }
    let challenge = make_zkpi_challenge(&statements, &rounds, &seals, &SIGNING_QUORUM)?;
    let challenge_wire = encode_zkpi(&ZkpiEnvelope {
        job_id,
        message: ZkpiMessage::Challenge(challenge),
    })
    .map_err(|error| error.to_string())?;
    let responses = SIGNING_QUORUM
        .iter()
        .map(|party| {
            let value = parties[*party - 1].call(
                "zkpi_round2",
                json!({
                    "job_id": hex::encode(job_id),
                    "challenge": BASE64.encode(&challenge_wire),
                }),
            )?;
            let raw = public_wire(&value, "zkPI round two")?;
            match decode_zkpi(&raw).map_err(|error| error.to_string())? {
                ZkpiEnvelope {
                    job_id: wire_job,
                    message: ZkpiMessage::Round2(value),
                } if wire_job == job_id => Ok(value),
                _ => Err("proof node returned another zkPI response".into()),
            }
        })
        .collect::<Result<Vec<_>, String>>()?;
    let proofs = assemble_ranges(
        key,
        &statements,
        &relations,
        &rounds,
        &seals,
        &responses,
        &SIGNING_QUORUM,
    )?;
    Ok((statements, proofs))
}

pub(super) fn authorize_zkpi<T: ProofPartyRpc>(
    parties: &mut [T],
    job_id: [u8; 32],
    partial: &zkpi::PartialInstruction,
    amount_range: &[u8],
    price_range: &[u8],
) -> Result<(), String> {
    let quote_digest = match partial.quote_binding {
        QuoteBinding::ProofDigest(value) => value,
        QuoteBinding::LegacyPackedKey(_) => {
            return Err("collaborative proof refuses a legacy quote key".into())
        }
    };
    let message = partial.digest();
    let signing_job = frost_signing_job(&message);
    for party in SIGNING_QUORUM {
        let value = parties[party - 1].call(
            "authorize_zkpi",
            json!({
                "job_id": hex::encode(job_id),
                "signing_job_id": hex::encode(signing_job),
                "message": BASE64.encode(message),
                "amount_range": BASE64.encode(amount_range),
                "price_range": BASE64.encode(price_range),
                "asset_commitment": hex::encode(partial.asset_commitment.compress().to_bytes()),
                "payer_handle": hex::encode(partial.payer_handle.compress().to_bytes()),
                "payee_handle": hex::encode(partial.payee_handle.compress().to_bytes()),
                "deadline": partial.deadline,
                "nonce": hex::encode(partial.nonce),
                "quote_digest": hex::encode(quote_digest),
            }),
        )?;
        if value.get("authorized").and_then(Value::as_bool) != Some(true) {
            return Err("proof node did not authorize the MPC-derived zkPI".into());
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prove_limit<T: ProofPartyRpc>(
    parties: &mut [T],
    job_id: [u8; 32],
    key: &Pedersen,
    instruction: &Instruction,
    direction: PriceLimitDirection,
    limit_commitment: RistrettoPoint,
    limit_context: [u8; 32],
) -> Result<ThresholdRangeProof, String> {
    let evaluation_wires = parties
        .iter_mut()
        .map(|party| call_wire(party, "limit_evaluations", job_id, "limit evaluation"))
        .collect::<Result<Vec<_>, _>>()?;
    let evaluations = evaluation_wires
        .iter()
        .map(|raw| match decode_limit(raw)? {
            LimitEnvelope {
                job_id: wire_job,
                message: LimitMessage::Evaluations(value),
            } if wire_job == job_id => Ok(value),
            _ => Err("proof node returned another limit evaluation".into()),
        })
        .collect::<Result<Vec<_>, String>>()?;
    let statement = limit_statement(&evaluations, SHAMIR_THRESHOLD)?;
    let expected = match direction {
        PriceLimitDirection::MaximumBuyPrice => limit_commitment - instruction.price_commitment,
        PriceLimitDirection::MinimumSellPrice => instruction.price_commitment - limit_commitment,
    };
    if statement.commitment.compress() != expected.compress() {
        return Err("MPC limit witness differs from the signed Taker limit".into());
    }
    let relation_evaluations = parties
        .iter_mut()
        .map(|party| {
            let value = party.call(
                "limit_bind",
                json!({
                    "job_id": hex::encode(job_id),
                    "evaluations": wire_array(&evaluation_wires),
                }),
            )?;
            let raw = public_wire(&value, "limit relation")?;
            match decode_limit(&raw)? {
                LimitEnvelope {
                    job_id: wire_job,
                    message: LimitMessage::RelationEvaluations(value),
                } if wire_job == job_id => Ok(value),
                _ => Err("proof node returned another limit relation".into()),
            }
        })
        .collect::<Result<Vec<_>, String>>()?;
    let relations = limit_relations(&statement, &relation_evaluations)?;
    let context = price_limit_context(
        direction,
        PRICE_BITS,
        &instruction.price_commitment,
        &limit_commitment,
        &limit_context,
    );
    let mut seals = Vec::with_capacity(SIGNING_QUORUM.len());
    let mut rounds = Vec::with_capacity(SIGNING_QUORUM.len());
    for party in SIGNING_QUORUM {
        let value = parties[party - 1].call(
            "limit_round1",
            json!({"job_id": hex::encode(job_id), "context": hex::encode(context)}),
        )?;
        let seal = public_wire(
            value
                .get("seal")
                .ok_or_else(|| "proof node omitted limit seal".to_owned())?,
            "limit seal",
        )?;
        let round = public_wire(
            value
                .get("round")
                .ok_or_else(|| "proof node omitted limit round".to_owned())?,
            "limit round",
        )?;
        seals.push(match decode_limit(&seal)? {
            LimitEnvelope {
                job_id: wire_job,
                message: LimitMessage::Round1Seal(value),
            } if wire_job == job_id => value,
            _ => return Err("proof node returned another limit seal".into()),
        });
        rounds.push(match decode_limit(&round)? {
            LimitEnvelope {
                job_id: wire_job,
                message: LimitMessage::Round1(value),
            } if wire_job == job_id => value,
            _ => return Err("proof node returned another limit round".into()),
        });
    }
    let challenge = make_limit_challenge(&statement, &rounds, &seals, &SIGNING_QUORUM, &context)?;
    let challenge_wire = encode_limit(&LimitEnvelope {
        job_id,
        message: LimitMessage::Challenge(challenge),
    })?;
    let responses = SIGNING_QUORUM
        .iter()
        .map(|party| {
            let value = parties[*party - 1].call(
                "limit_round2",
                json!({
                    "job_id": hex::encode(job_id),
                    "challenge": BASE64.encode(&challenge_wire),
                }),
            )?;
            let raw = public_wire(&value, "limit response")?;
            match decode_limit(&raw)? {
                LimitEnvelope {
                    job_id: wire_job,
                    message: LimitMessage::Round2(value),
                } if wire_job == job_id => Ok(value),
                _ => Err("proof node returned another limit response".into()),
            }
        })
        .collect::<Result<Vec<_>, String>>()?;
    let proof = assemble_limit(
        key,
        &statement,
        &relations,
        &rounds,
        &seals,
        &responses,
        &SIGNING_QUORUM,
        &context,
    )?;
    threshold_price_limit(
        key,
        &instruction.price_commitment,
        &limit_commitment,
        direction,
        PRICE_BITS,
        &limit_context,
        proof.clone(),
    )?;
    Ok(proof)
}

pub(super) fn prove_dvp<T: ProofPartyRpc>(
    parties: &mut [T],
    job_id: [u8; 32],
    key: &Pedersen,
    instruction: &Instruction,
) -> Result<(DvpProofs, RistrettoPoint, RistrettoPoint, RistrettoPoint), String> {
    let evaluation_wires = parties
        .iter_mut()
        .map(|party| call_wire(party, "dvp_evaluations", job_id, "DvP evaluation"))
        .collect::<Result<Vec<_>, _>>()?;
    let evaluations = evaluation_wires
        .iter()
        .map(
            |raw| match decode_dvp(raw).map_err(|error| error.to_string())? {
                DvpEnvelope {
                    job_id: wire_job,
                    message: DvpMessage::Evaluations(value),
                } if wire_job == job_id => Ok(value),
                _ => Err("proof node returned another DvP evaluation".into()),
            },
        )
        .collect::<Result<Vec<_>, String>>()?;
    let constant = |values: BTreeMap<usize, RistrettoPoint>| -> Result<RistrettoPoint, String> {
        coefficient_commitments_from_evaluations(&values, SHAMIR_THRESHOLD).and_then(|ladder| {
            ladder
                .first()
                .copied()
                .ok_or_else(|| "DvP coefficient ladder is empty".into())
        })
    };
    let cash_commitment = constant(
        evaluations
            .iter()
            .map(|node| (node.party, node.product.relation))
            .collect(),
    )?;
    let securities_remainder = constant(
        evaluations
            .iter()
            .map(|node| (node.party, node.securities_remainder.value))
            .collect(),
    )?;
    let cash_remainder = constant(
        evaluations
            .iter()
            .map(|node| (node.party, node.cash_remainder.value))
            .collect(),
    )?;
    let statements = dvp_statements(
        &instruction.amount_commitment,
        &instruction.price_commitment,
        &cash_commitment,
        &securities_remainder,
        &cash_remainder,
        &evaluations,
        SHAMIR_THRESHOLD,
    )?;
    let relation_evaluations = parties
        .iter_mut()
        .map(|party| {
            let value = party.call(
                "dvp_bind",
                json!({
                    "job_id": hex::encode(job_id),
                    "evaluations": wire_array(&evaluation_wires),
                }),
            )?;
            let raw = public_wire(&value, "DvP relation")?;
            match decode_dvp(&raw).map_err(|error| error.to_string())? {
                DvpEnvelope {
                    job_id: wire_job,
                    message: DvpMessage::RelationEvaluations(value),
                } if wire_job == job_id => Ok(value),
                _ => Err("proof node returned another DvP relation".into()),
            }
        })
        .collect::<Result<Vec<_>, String>>()?;
    let relations = dvp_relation_statements(&statements, &relation_evaluations)?;

    let mut seals = Vec::with_capacity(SIGNING_QUORUM.len());
    let mut rounds = Vec::with_capacity(SIGNING_QUORUM.len());
    for party in SIGNING_QUORUM {
        let value =
            parties[party - 1].call("dvp_round1", json!({"job_id": hex::encode(job_id)}))?;
        let seal = public_wire(
            value
                .get("seal")
                .ok_or_else(|| "proof node omitted DvP round-one seal".to_owned())?,
            "DvP round-one seal",
        )?;
        let round = public_wire(
            value
                .get("round")
                .ok_or_else(|| "proof node omitted DvP round one".to_owned())?,
            "DvP round one",
        )?;
        seals.push(
            match decode_dvp(&seal).map_err(|error| error.to_string())? {
                DvpEnvelope {
                    job_id: wire_job,
                    message: DvpMessage::Round1Seal(value),
                } if wire_job == job_id => value,
                _ => return Err("proof node returned another DvP seal".into()),
            },
        );
        rounds.push(
            match decode_dvp(&round).map_err(|error| error.to_string())? {
                DvpEnvelope {
                    job_id: wire_job,
                    message: DvpMessage::Round1(value),
                } if wire_job == job_id => value,
                _ => return Err("proof node returned another DvP round".into()),
            },
        );
    }
    let challenge = make_dvp_challenge(&statements, &rounds, &seals, &SIGNING_QUORUM)?;
    let challenge_wire = encode_dvp(&DvpEnvelope {
        job_id,
        message: DvpMessage::Challenge(challenge),
    })
    .map_err(|error| error.to_string())?;
    let responses = SIGNING_QUORUM
        .iter()
        .map(|party| {
            let value = parties[*party - 1].call(
                "dvp_round2",
                json!({
                    "job_id": hex::encode(job_id),
                    "challenge": BASE64.encode(&challenge_wire),
                }),
            )?;
            let raw = public_wire(&value, "DvP round two")?;
            match decode_dvp(&raw).map_err(|error| error.to_string())? {
                DvpEnvelope {
                    job_id: wire_job,
                    message: DvpMessage::Round2(value),
                } if wire_job == job_id => Ok(value),
                _ => Err("proof node returned another DvP response".into()),
            }
        })
        .collect::<Result<Vec<_>, String>>()?;
    let proofs = assemble_dvp_proofs(
        key,
        &statements,
        &relations,
        &rounds,
        &seals,
        &responses,
        &SIGNING_QUORUM,
    )?;
    if !verify_product(
        key,
        &mut Transcript::new(DVP_PRODUCT_CONTEXT),
        &instruction.amount_commitment,
        &instruction.price_commitment,
        &cash_commitment,
        &proofs.product,
    ) || !verify_threshold_range(
        key,
        &securities_remainder,
        &proofs.securities_remainder,
        DVP_SECURITIES_REMAINDER_CONTEXT,
    ) || !verify_threshold_range(
        key,
        &cash_remainder,
        &proofs.cash_remainder,
        DVP_CASH_REMAINDER_CONTEXT,
    ) {
        return Err("public verifier rejected the MPC-derived DvP proof".into());
    }
    Ok((
        proofs,
        cash_commitment,
        securities_remainder,
        cash_remainder,
    ))
}

pub(super) fn opening_share(value: &Value) -> Result<EncryptedOpeningShare, String> {
    let party = value
        .get("party")
        .and_then(Value::as_u64)
        .and_then(|p| usize::try_from(p).ok())
        .ok_or("opening party is invalid")?;
    let share = EncryptedOpeningShare {
        party,
        recipient_public: serde_json::from_value(
            value
                .get("recipient_public")
                .cloned()
                .ok_or("opening recipient public key is absent")?,
        )
        .map_err(|e| e.to_string())?,
        sealed: serde_json::from_value(
            value
                .get("sealed")
                .cloned()
                .ok_or("authenticated opening payload is absent")?,
        )
        .map_err(|e| e.to_string())?,
        blinding_adjustment: Scalar::ZERO,
    };
    share.validate()?;
    Ok(share)
}

pub(super) fn collect_opening<T: ProofPartyRpc>(
    parties: &mut [T],
    job_id: [u8; 32],
    leg: &str,
    recipient: RistrettoPoint,
) -> Result<OpeningEnvelope, String> {
    let context = opening_context(&job_id, leg)?;
    let recipient_wire = hex::encode(recipient.compress().to_bytes());
    let context_wire = hex::encode(context);
    let shares = SIGNING_QUORUM
        .iter()
        .map(|party| {
            let value = parties[*party - 1].call(
                "claim_opening_share",
                json!({
                    "job_id": hex::encode(job_id),
                    "leg": leg,
                    "recipient_view": recipient_wire.clone(),
                }),
            )?;
            if value.get("context").and_then(Value::as_str) != Some(context_wire.as_str())
                || value.get("recipient_view").and_then(Value::as_str)
                    != Some(recipient_wire.as_str())
            {
                return Err("proof node changed an opening context or recipient".into());
            }
            opening_share(&value)
        })
        .collect::<Result<Vec<_>, String>>()?;
    OpeningEnvelope::new(context, SHAMIR_THRESHOLD + 1, recipient, shares)
}

pub(super) fn call_wire<T: ProofPartyRpc>(
    party: &mut T,
    method: &str,
    job_id: [u8; 32],
    name: &str,
) -> Result<Vec<u8>, String> {
    let value = party.call(method, json!({"job_id": hex::encode(job_id)}))?;
    public_wire(&value, name)
}

pub(super) fn public_wire(value: &Value, name: &str) -> Result<Vec<u8>, String> {
    let raw = BASE64
        .decode(
            value
                .as_str()
                .ok_or_else(|| format!("proof node {name} is not a public wire"))?,
        )
        .map_err(|_| format!("proof node {name} is not valid base64"))?;
    if raw.is_empty() || raw.len() > MAX_PUBLIC_WIRE_BYTES {
        return Err(format!("proof node {name} exceeds its fixed bound"));
    }
    Ok(raw)
}

pub(super) fn wire_array(wires: &[Vec<u8>]) -> Value {
    Value::Array(
        wires
            .iter()
            .map(|wire| Value::String(BASE64.encode(wire)))
            .collect(),
    )
}

pub(super) fn point(value: Option<&Value>, name: &str) -> Result<RistrettoPoint, String> {
    let encoded: [u8; 32] = hex::decode(
        value
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{name} omitted its point"))?,
    )
    .map_err(|_| format!("{name} point is not hexadecimal"))?
    .try_into()
    .map_err(|_| format!("{name} point is not 32 bytes"))?;
    CompressedRistretto(encoded)
        .decompress()
        .ok_or_else(|| format!("{name} point is not canonical"))
}
