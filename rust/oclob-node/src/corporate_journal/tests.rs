
use super::*;
use crate::network::ClusterNodePublic;
use curve25519_dalek::scalar::Scalar;
use oclob_core::application_crypto::SigningKey;
use oclob_core::{SecretOrder, Side, TimeInForce};
use oclob_edge::{EdgeOrderBundle, NodeDecryptionKey, NodeEncryptionKey, MPC_PARTIES};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Barrier};
use std::thread;

struct Files {
    root: PathBuf,
}
impl Files {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "oclob-corporate-journal-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        Self { root }
    }
    fn path(&self) -> PathBuf {
        self.root.join("journal.enc")
    }
}
impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn fixture() -> (CorporateNativeConfig, ClusterPublicConfig) {
    let config = CorporateNativeConfig {
        deployment_crypto_policy: crate::deployment_policy::test_policy(),
        host: "unit-defmi".into(),
        port: 9443,
        server_name: "unit-defmi".into(),
        claim_authorization_endpoint: oclob_edge::ClaimAuthorizationEndpoint {
            host: "unit-claim-authority".into(),
            port: 9890,
            server_name: "unit-claim-authority".into(),
            certificate_sha256: [31; 32],
        },
        venue_id: [1; 32],
        defmi_id: [2; 32],
        issuer_public: SigningKey::from_bytes(&[3; 64]).hybrid_public_key(),
        facility_id: [4; 32],
        asset_id: [5; 32],
        facility_values: [120, 0, 0],
        facility_blindings: [Scalar::from(9u64).to_bytes(), [0; 32], [0; 32]],
        wallet_spend_secret: Scalar::from(10u64).to_bytes(),
        wallet_opening_seed: vec![28; 96],
        credential_custody_seed: vec![29; 96],
        identity_seed: [11; 32],
    };
    let cluster = ClusterPublicConfig {
        version: 6,
        deployment_crypto_policy: config.deployment_crypto_policy.clone(),
        market_id: "CORPORATE-UNIT".into(),
        program: "oclob_match_v1".into(),
        settlement_release_threshold: 3,
        nodes: (0..7)
            .map(|i| ClusterNodePublic {
                party: i,
                host: format!("unit-node-{i}"),
                rpc_port: 7443,
                proof_port: 8443,
                server_name: format!("unit-node-{i}"),
                tls_certificate_sha256: [i as u8 + 1; 32],
                share_encryption_key: NodeDecryptionKey::generate().unwrap().public_key().unwrap(),
                receipt_verifying_key: SigningKey::from_bytes(&[i as u8 + 51; 64])
                    .verifying_key()
                    .to_bytes(),
            })
            .collect(),
    };
    (config, cluster)
}

fn intent(seed: u8) -> StoredCorporateIntent {
    let order = SecretOrder::new_with_dekyx_nullifier(
        "CORPORATE-UNIT",
        Side::Sell,
        100,
        60,
        TimeInForce::GoodTilCancelled,
        1000,
        [12; 32],
        [13; 32],
        [seed; 32],
        [seed + 1; 32],
    )
    .unwrap();
    StoredCorporateIntent {
        input_digest: [14; 32],
        order_wire: order.to_secret_wire(),
        signing_key: [seed; 64],
        eligibility_commitment: [15; 32],
        accepted_at: 100,
        expires_at: 1000,
        reserve_send_tracking: true,
    }
}

#[test]
fn enrolled_holder_survives_encrypted_journal_restart_and_cannot_be_silently_reissued() {
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    let (mut verifier, issuer) =
        oclob_dekyx::deterministic_demo_environment(&cluster.market_id).unwrap();
    let scope = verifier.requirement().scope_digest;
    assert!(journal.enrolled_eligibility(&config, scope).is_err());
    let wallet = issuer
        .issue_wallet(21, b"durable-holder", &mut rand::rngs::OsRng)
        .unwrap();
    let public = zkfmi_crypto::traits::KemDecapsulator::public_key(
        &config.credential_custody_key().unwrap(),
    );
    let encrypted = wallet.seal_custody(&public).unwrap();
    let credential_digest = wallet.credential_digest().unwrap();
    let nullifier = wallet.subject_nullifier();
    journal
        .enroll_eligibility(&config, scope, &encrypted)
        .unwrap();
    journal
        .enroll_eligibility(&config, scope, &encrypted)
        .unwrap();
    let replacement = issuer
        .issue_wallet(21, b"replacement-holder", &mut rand::rngs::OsRng)
        .unwrap();
    assert!(journal
        .enroll_eligibility(&config, scope, &replacement.seal_custody(&public).unwrap())
        .is_err());
    drop(wallet);
    drop(journal);
    let journal = NativeCorporateJournal::open(files.path(), &[19; 32], &config, &cluster).unwrap();
    let restored = journal.enrolled_eligibility(&config, scope).unwrap();
    assert_eq!(restored.credential_digest().unwrap(), credential_digest);
    assert_eq!(restored.subject_nullifier(), nullifier);
    let proof = restored
        .present([77; 32], [78; 32], 1000, &mut rand::rngs::OsRng)
        .unwrap();
    verifier
        .verify_order([77; 32], nullifier, 1000, &proof, 100)
        .unwrap();
    assert!(verifier
        .verify_order([77; 32], nullifier, 1000, &proof, 100)
        .is_err());
    let mut bad = config.clone();
    // X25519 clamps the low three bits; change an effective secret bit.
    bad.credential_custody_seed[0] ^= 8;
    assert!(journal.enrolled_eligibility(&bad, scope).is_err());
    bad = config.clone();
    bad.credential_custody_seed[32] ^= 1;
    assert!(journal.enrolled_eligibility(&bad, scope).is_err());
    bad.credential_custody_seed = bad.wallet_opening_seed.clone();
    assert!(bad.credential_custody_key().is_err());
}

fn authorized_intent(
    config: &CorporateNativeConfig,
    seed: u8,
) -> (
    StoredCorporateIntent,
    crate::corporate_authorization::CorporateReserveAuthorization,
) {
    let (_, issuer) = oclob_dekyx::deterministic_demo_environment("CORPORATE-UNIT").unwrap();
    let wallet = issuer
        .issue_wallet(u64::from(seed), &[seed], &mut rand::rngs::OsRng)
        .unwrap();
    let handle = zkpi::handles::Identity::from_seed(config.identity_seed).handle(b"defmi:oclob:v1");
    let order = SecretOrder::new_with_dekyx_nullifier(
        "CORPORATE-UNIT",
        Side::Sell,
        100,
        60,
        TimeInForce::GoodTilCancelled,
        1000,
        handle.point.compress().to_bytes(),
        wallet.subject_nullifier(),
        [seed; 32],
        [seed + 1; 32],
    )
    .unwrap();
    let intent = StoredCorporateIntent {
        input_digest: [seed; 32],
        order_wire: order.to_secret_wire(),
        signing_key: [seed; 64],
        eligibility_commitment: [15; 32],
        accepted_at: 100,
        expires_at: 1000,
        reserve_send_tracking: true,
    };
    let scope = defmi::application_reservation::ApplicationReserveScope {
        application_binding: zkpi_defmi_sdk::application::oclob_manifest_v1()
            .digest()
            .unwrap(),
        venue_id: config.venue_id,
        defmi_id: config.defmi_id,
        committee_key_digest: [7; 32],
        pq_committee_digest: [8; 32],
        committee_epoch: 1,
        amount_bits: 32,
    };
    let authorization = crate::corporate_authorization::CorporateReserveAuthorization::create(
        config,
        scope,
        &wallet,
        &order,
        &handle,
        intent.eligibility_commitment,
        &SigningKey::from_bytes(&intent.signing_key),
        100,
    )
    .unwrap();
    (intent, authorization)
}

// API state-machine fixtures, not network or financial acceptance.
fn api_fixture(files: &Files) -> crate::corporate_api::CorporateApi {
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[81; 32], &config, &cluster).unwrap();
    let queue = crate::corporate_dispatch::NativeCorporateDispatch::initialize(
        files.root.join("dispatch.enc"),
        &[81; 32],
    )
    .unwrap();
    crate::corporate_api::CorporateApi {
        config,
        cluster,
        journal,
        queue,
        identity: crate::network::ClientIdentityConfig {
            version: 2,
            tls_certificate: "not-used.pem".into(),
            tls_private_key: "not-used.key".into(),
            tls_ca: "not-used-ca.pem".into(),
            application_signing_key: "not-used.raw".into(),
        },
    }
}
fn api_request(
    api: &crate::corporate_api::CorporateApi,
    id: &str,
) -> crate::corporate_api::CorporateRequest {
    let (intent, authorization) = authorized_intent(&api.config, 21);
    crate::corporate_api::CorporateRequest::Enqueue {
        request_id: id.into(),
        intent: Box::new(intent),
        authorization: Box::new(authorization),
        source_note: None,
    }
}
#[test]
fn corporate_api_exact_retry_survives_reopen_and_does_not_reserve() {
    use crate::corporate_api::{CorporateApi, CorporateRequest, CorporateResponse};
    let files = Files::new();
    let api = api_fixture(&files);
    let request = api_request(&api, "api-order-1");
    let bytes = serde_json::to_vec(&request).unwrap();
    assert!(matches!(
        api.handle(request, 101).unwrap(),
        CorporateResponse::Queued {
            already_present: false,
            ..
        }
    ));
    assert!(api
        .journal
        .stage::<PreparedCorporateReserve>("api-order-1", "reserve")
        .unwrap()
        .is_none());
    let reopened = CorporateApi {
        journal: NativeCorporateJournal::open(files.path(), &[81; 32], &api.config, &api.cluster)
            .unwrap(),
        queue: crate::corporate_dispatch::NativeCorporateDispatch::open(
            files.root.join("dispatch.enc"),
            &[81; 32],
        )
        .unwrap(),
        config: api.config,
        cluster: api.cluster,
        identity: api.identity,
    };
    assert!(matches!(
        reopened
            .handle(serde_json::from_slice(&bytes).unwrap(), 1100)
            .unwrap(),
        CorporateResponse::Queued {
            already_present: true,
            ..
        }
    ));
    assert_eq!(reopened.queue.summaries().unwrap().len(), 1);
    let mut changed: CorporateRequest = serde_json::from_slice(&bytes).unwrap();
    if let CorporateRequest::Enqueue { intent, .. } = &mut changed {
        intent.input_digest[0] ^= 1;
    }
    assert!(reopened.handle(changed, 101).is_err());
    let mut changed: CorporateRequest = serde_json::from_slice(&bytes).unwrap();
    if let CorporateRequest::Enqueue { source_note, .. } = &mut changed {
        *source_note = Some([51; 32]);
    }
    assert!(reopened.handle(changed, 101).is_err());
    assert_eq!(reopened.queue.summaries().unwrap().len(), 1);
}
#[test]
fn corporate_api_accepts_separate_client_outbox_and_replays_original_authorization() {
    use crate::corporate_api::{CorporateRequest, CorporateResponse};
    let server_files = Files::new();
    let client_files = Files::new();
    let api = api_fixture(&server_files);
    let client = NativeCorporateJournal::initialize(
        client_files.path(),
        &[82; 32],
        &api.config,
        &api.cluster,
    )
    .unwrap();
    let (intent, authorization) = authorized_intent(&api.config, 21);
    client.save_intent("external-1", &intent).unwrap();
    client
        .save_authorization("external-1", &authorization, &api.config)
        .unwrap();
    let client_bytes = fs::read(client_files.path()).unwrap();
    assert!(api.journal.intent("external-1").unwrap().is_none());
    let request = || CorporateRequest::Enqueue {
        request_id: "external-1".into(),
        intent: Box::new(client.intent("external-1").unwrap().unwrap()),
        authorization: Box::new(client.authorization("external-1").unwrap().unwrap()),
        source_note: None,
    };
    assert!(matches!(
        api.handle(request(), 101).unwrap(),
        CorporateResponse::Queued {
            already_present: false,
            ..
        }
    ));
    assert!(matches!(
        api.handle(request(), 1100).unwrap(),
        CorporateResponse::Queued {
            already_present: true,
            ..
        }
    ));
    assert_eq!(api.queue.summaries().unwrap().len(), 1);
    assert_eq!(client_bytes, fs::read(client_files.path()).unwrap());
    assert!(!client_files.root.join("dispatch.enc").exists());
    assert!(client.reservations().unwrap().is_empty());
    assert!(NativeCorporateJournal::open(
        server_files.path(),
        &[82; 32],
        &api.config,
        &api.cluster
    )
    .is_err());
}

#[test]
fn corporate_api_rejects_invalid_or_expired_intake_before_writing() {
    use crate::corporate_api::CorporateRequest;
    let files = Files::new();
    let api = api_fixture(&files);
    for id in ["bad/path", "has.dot", ""] {
        assert!(api.handle(api_request(&api, id), 101).is_err());
    }
    assert!(api.handle(api_request(&api, "expired"), 1001).is_err());
    let mut mismatch = api_request(&api, "mismatch");
    if let CorporateRequest::Enqueue { authorization, .. } = &mut mismatch {
        authorization.mandate.facility_id = [99; 32];
    }
    assert!(api.handle(mismatch, 101).is_err());
    assert!(api.queue.summaries().unwrap().is_empty());
    for id in ["expired", "mismatch"] {
        assert!(api.journal.intent(id).unwrap().is_none());
    }
}

#[test]
fn original_authorization_checks_terms_identity_signature_scope_and_openings() {
    let (config, _) = fixture();
    let (_, original) = authorized_intent(&config, 21);
    original.validate(&config).unwrap();
    let mut changed = original.clone();
    changed.order_wire[0] ^= 1;
    assert!(changed.validate(&config).is_err());
    changed = original.clone();
    changed.mandate.valid_until -= 1;
    assert!(changed.validate(&config).is_err());
    changed = original.clone();
    changed.identity.nullifier[0] ^= 1;
    assert!(changed.validate(&config).is_err());
    changed = original.clone();
    changed.identity.context.request_digest[0] ^= 1;
    assert!(changed.validate(&config).is_err());
    changed = original.clone();
    changed.reserve_reblinding = [255; 32];
    assert!(changed.validate(&config).is_err());
    changed = original.clone();
    changed.reserve_blinding = Scalar::from(99u64).to_bytes();
    assert!(changed.validate(&config).is_err());
    let mut other = config;
    other.defmi_id = [99; 32];
    assert!(original.validate(&other).is_err());
}

#[test]
fn signed_authorization_survives_encrypted_reopen_without_issuer_or_witness() {
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    let (intent, authorization) = authorized_intent(&config, 21);
    journal.save_intent("auth-001", &intent).unwrap();
    let saved = journal
        .save_authorization("auth-001", &authorization, &config)
        .unwrap();
    let digest = saved.digest().unwrap();
    assert!(journal
        .stage::<serde_json::Value>("auth-001", "reserve")
        .unwrap()
        .is_none());
    let bytes = fs::read(files.path()).unwrap();
    assert!(!bytes
        .windows(intent.order_wire.len())
        .any(|w| w == intent.order_wire));
    assert!(!bytes
        .windows(intent.signing_key.len())
        .any(|w| w == intent.signing_key));
    drop(journal);
    let reopened =
        NativeCorporateJournal::open(files.path(), &[19; 32], &config, &cluster).unwrap();
    let restored = reopened.authorization("auth-001").unwrap().unwrap();
    restored.validate(&config).unwrap();
    assert_eq!(restored.digest().unwrap(), digest);
    assert!(restored.mandate == saved.mandate);
    assert_eq!(restored.order_wire, intent.order_wire);
    let (another, other_authorization) = authorized_intent(&config, 22);
    assert!(reopened
        .save_authorization("auth-001", &other_authorization, &config)
        .is_err());
    assert!(reopened.save_intent("auth-001", &another).is_err());
}

#[test]
fn claim_keys_and_randomized_signed_response_are_first_write_and_exact_after_restart() {
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    let signer = SigningKey::from_bytes(&[71; 64]);
    let issue = NativeClaimAuthorizationIssue {
        version: CLAIM_AUTHORIZATION_ISSUE_VERSION,
        instruction_nullifier: [72; 32],
        payer: oclob_settlement::native::NativeClaimReservation {
            reservation_id: [73; 32],
            participant_handle: [74; 32],
            asset_id: [75; 32],
            sequence: 4,
        },
        payee: oclob_settlement::native::NativeClaimReservation {
            reservation_id: [76; 32],
            participant_handle: [77; 32],
            asset_id: [78; 32],
            sequence: 9,
        },
    };
    let mut unverified_counterparty = issue.clone();
    unverified_counterparty.payee.participant_handle[0] ^= 1;
    let payer = journal
        .issue_claim_authorizations(
            &unverified_counterparty,
            issue.payer.reservation_id,
            100,
            &signer,
        )
        .unwrap();
    let first_wire = serde_json::to_vec(&payer).unwrap();
    let retry = journal
        .issue_claim_authorizations(&issue, issue.payer.reservation_id, 101, &signer)
        .unwrap();
    assert_eq!(serde_json::to_vec(&retry).unwrap(), first_wire);
    payer
        .verify(&issue, signer.verifying_key().to_bytes())
        .unwrap();

    let payee = journal
        .issue_claim_authorizations(&issue, issue.payee.reservation_id, 100, &signer)
        .unwrap();
    assert_eq!(
        payer.claims.map(|claim| claim.leg),
        [
            NativeClaimLeg::SecuritiesDelivery,
            NativeClaimLeg::CashRefund,
        ]
    );
    assert_eq!(
        payee.claims.map(|claim| claim.leg),
        [
            NativeClaimLeg::SecuritiesRefund,
            NativeClaimLeg::CashDelivery,
        ]
    );
    let fingerprints = payer
        .claims
        .iter()
        .chain(&payee.claims)
        .map(|claim| claim.authorization.key_fingerprint)
        .collect::<BTreeSet<_>>();
    assert_eq!(fingerprints.len(), 4);

    let encrypted = fs::read(files.path()).unwrap();
    assert!(!encrypted
        .windows(first_wire.len())
        .any(|window| window == first_wire));
    drop(journal);
    let reopened =
        NativeCorporateJournal::open(files.path(), &[19; 32], &config, &cluster).unwrap();
    let restored = reopened
        .saved_claim_authorizations(
            &issue,
            issue.payer.reservation_id,
            signer.verifying_key().to_bytes(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(serde_json::to_vec(&restored).unwrap(), first_wire);
    let recipient_view =
        curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT * Scalar::from(17_u64);
    let recipient_key = zkfmi_crypto::hybrid::kem::HybridKemKey::from_seed(&[81; 96]);
    let recipient_public = zkfmi_crypto::traits::KemDecapsulator::public_key(&recipient_key);
    let context = [82; 32];
    let share = zkpi_proofs::opening_envelope::encrypt_opening_share(
        context,
        1,
        Scalar::from(3_u64),
        Scalar::from(5_u64),
        &recipient_view,
        &recipient_public,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let mut claim = NoteClaim {
        claim_id: [1; 32],
        asset_id: issue.payee.asset_id,
        value_commitment: [2; 32],
        recipient_commitment: payer.claims[0].recipient_commitment,
        authorization: payer.claims[0].authorization,
        source_hold_id: issue.payee.reservation_id,
        kind: defmi::note_chain::NoteClaimKind::Delivery,
        opening_envelope: zkpi_proofs::opening_envelope::OpeningEnvelope::new(
            context,
            1,
            recipient_view,
            vec![share],
        )
        .unwrap(),
    };
    claim.claim_id = claim.derived_id().unwrap();
    let restored_signer = reopened.claim_authorization(&claim).unwrap();
    assert_eq!(restored_signer.commitment().unwrap(), claim.authorization);

    let mut conflicting = issue.clone();
    conflicting.instruction_nullifier[0] ^= 1;
    assert!(reopened
        .issue_claim_authorizations(&conflicting, conflicting.payer.reservation_id, 102, &signer,)
        .is_err());
    let wrong_signer = SigningKey::from_bytes(&[79; 64]);
    assert!(reopened
        .saved_claim_authorizations(
            &issue,
            issue.payer.reservation_id,
            wrong_signer.verifying_key().to_bytes(),
        )
        .is_err());

    let mut next_issue = issue.clone();
    next_issue.instruction_nullifier = [80; 32];
    next_issue.payer.sequence += 1;
    next_issue.payee.sequence += 1;
    let next = reopened
        .issue_claim_authorizations(&next_issue, next_issue.payer.reservation_id, 103, &signer)
        .unwrap();
    assert!(next
        .claims
        .iter()
        .all(|claim| !fingerprints.contains(&claim.authorization.key_fingerprint)));
}

#[test]
fn rejected_unprepared_authorization_is_fenced_and_advances_fifo_after_restart() {
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    let (first, authorization) = authorized_intent(&config, 21);
    let (second, _) = authorized_intent(&config, 22);
    journal.save_intent("first", &first).unwrap();
    journal
        .save_authorization("first", &authorization, &config)
        .unwrap();
    journal.save_intent("second", &second).unwrap();
    assert!(journal.require_turn("second").is_err());
    journal
        .end_unprepared_authorization("first", 101, AuthorizationEndReason::InsufficientFunding)
        .unwrap();
    assert!(journal
        .mark_reserve_send_started("first", authorization.digest().unwrap(), 102)
        .is_err());
    assert!(journal.require_turn("first").is_err());
    journal.require_turn("second").unwrap();
    drop(journal);
    let journal = NativeCorporateJournal::open(files.path(), &[19; 32], &config, &cluster).unwrap();
    assert!(journal.ended_authorization("first").unwrap().is_some());
    assert!(journal
        .mark_reserve_send_started("first", authorization.digest().unwrap(), 103)
        .is_err());
    journal.require_turn("second").unwrap();
}

#[test]
fn local_authorization_end_refuses_live_deadline_legacy_and_prepared_or_sent_work() {
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    let (intent, authorization) = authorized_intent(&config, 21);
    for stage in ["reserve", "admission", "delivery"] {
        journal.save_intent(stage, &intent).unwrap();
        journal
            .save_authorization(stage, &authorization, &config)
            .unwrap();
        // Unit-only presence fixture: no fake financial receipt is used by
        // any integration journey. Any existing financial stage must block.
        journal
            .save_stage(
                stage,
                stage,
                &serde_json::json!({"unit_presence_only":true}),
                &intent,
            )
            .unwrap();
        assert!(journal
            .end_unprepared_authorization(stage, 1001, AuthorizationEndReason::Expired)
            .is_err());
    }
    journal.save_intent("live", &intent).unwrap();
    journal
        .save_authorization("live", &authorization, &config)
        .unwrap();
    assert!(journal
        .end_unprepared_authorization("live", 1000, AuthorizationEndReason::Expired)
        .is_err());
    journal
        .mark_reserve_send_started("live", authorization.digest().unwrap(), 101)
        .unwrap();
    assert!(journal
        .end_unprepared_authorization("live", 1001, AuthorizationEndReason::Expired)
        .is_err());
    let mut legacy = intent;
    legacy.reserve_send_tracking = false;
    journal.save_intent("legacy", &legacy).unwrap();
    journal
        .save_authorization("legacy", &authorization, &config)
        .unwrap();
    assert!(journal
        .end_unprepared_authorization("legacy", 1001, AuthorizationEndReason::Expired)
        .is_err());
}

#[test]
fn authorized_expiry_and_interrupted_local_end_finish_without_network_or_tls() {
    use crate::corporate_dispatch::{DispatchProgress, NativeCorporateDispatch};
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    let queue_path = files.root.join("dispatch.enc");
    let queue = NativeCorporateDispatch::initialize(&queue_path, &[19; 32]).unwrap();
    let (intent, authorization) = authorized_intent(&config, 21);
    for id in ["expired", "interrupted"] {
        journal.save_intent(id, &intent).unwrap();
        journal
            .save_authorization(id, &authorization, &config)
            .unwrap();
        assert!(!queue
            .enqueue_authorized(&journal, &config, id, None)
            .unwrap());
        assert!(queue
            .enqueue_authorized(&journal, &config, id, None)
            .unwrap());
    }
    let unavailable = crate::network::ClientIdentityConfig {
        version: 2,
        tls_certificate: "/intentionally-missing".into(),
        tls_private_key: "/intentionally-missing".into(),
        tls_ca: "/intentionally-missing".into(),
        application_signing_key: "/intentionally-missing".into(),
    };
    assert_eq!(
        queue
            .pump(
                &config,
                &unavailable,
                &cluster,
                &journal,
                1001,
                2,
                |_| panic!("no financial side effect allowed")
            )
            .unwrap(),
        DispatchProgress::NeverReserved {
            request_id: "expired".into()
        }
    );
    // Model the precise local crash boundary: end is durable, queue is not.
    journal
        .end_unprepared_authorization(
            "interrupted",
            1001,
            AuthorizationEndReason::InsufficientFunding,
        )
        .unwrap();
    drop(queue);
    let queue = NativeCorporateDispatch::open(&queue_path, &[19; 32]).unwrap();
    assert_eq!(
        queue
            .pump(
                &config,
                &unavailable,
                &cluster,
                &journal,
                1002,
                2,
                |_| panic!("no financial side effect allowed")
            )
            .unwrap(),
        DispatchProgress::FundingRejected {
            request_id: "interrupted".into()
        }
    );
    assert!(queue.summaries().unwrap().iter().all(|e| matches!(
        e.state,
        zkpi_defmi_sdk::corporate::OutboxState::AbortedBeforeReserve { .. }
    )));
    for id in ["expired", "interrupted"] {
        assert!(journal
            .stage::<serde_json::Value>(id, "reserve")
            .unwrap()
            .is_none());
        assert!(journal
            .mark_reserve_send_started(id, authorization.digest().unwrap(), 1003)
            .is_err());
    }
}

#[test]
fn intake_lock_excludes_independent_journal_writer_and_releases_on_drop() {
    let files = Files::new();
    let (config, cluster) = fixture();
    let first =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    let second = NativeCorporateJournal::open(files.path(), &[19; 32], &config, &cluster).unwrap();
    let guard = first.acquire_intake().unwrap();
    assert!(crate::corporate_dispatch::acquire_corporate_lock(
        &second.path.with_extension("intake.lock"),
        false
    )
    .is_err());
    drop(guard);
    assert!(second.acquire_intake().is_ok());
}

#[test]
fn unsent_expiry_fence_prevents_future_send_and_survives_restart() {
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    journal.save_intent("fenced-001", &intent(21)).unwrap();
    assert!(!journal
        .seal_never_dispatched("fenced-001", [31; 32], 1000)
        .unwrap());
    assert!(journal
        .seal_never_dispatched("fenced-001", [31; 32], 1001)
        .unwrap());
    assert!(journal
        .mark_reserve_send_started("fenced-001", [31; 32], 1002)
        .is_err());
    drop(journal);
    let reopened =
        NativeCorporateJournal::open(files.path(), &[19; 32], &config, &cluster).unwrap();
    assert!(reopened
        .seal_never_dispatched("fenced-001", [31; 32], 1003)
        .unwrap());
    assert!(reopened
        .mark_reserve_send_started("fenced-001", [32; 32], 1004)
        .is_err());
}

#[test]
fn legacy_or_ambiguous_send_cannot_be_reclassified_as_never_reserved() {
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    let mut legacy = intent(21);
    legacy.reserve_send_tracking = false;
    journal.save_intent("legacy-001", &legacy).unwrap();
    assert!(!journal
        .seal_never_dispatched("legacy-001", [31; 32], 1001)
        .unwrap());
    journal.save_intent("ambiguous-001", &intent(22)).unwrap();
    journal
        .mark_reserve_send_started("ambiguous-001", [32; 32], 999)
        .unwrap();
    assert!(!journal
        .seal_never_dispatched("ambiguous-001", [32; 32], 1001)
        .unwrap());
}

#[test]
fn concurrent_send_and_unsent_expiry_have_only_one_durable_winner() {
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    journal.save_intent("racing-001", &intent(21)).unwrap();
    let barrier = std::sync::Barrier::new(2);
    let (sent, fenced) = std::thread::scope(|scope| {
        let sending = scope.spawn(|| {
            barrier.wait();
            journal
                .mark_reserve_send_started("racing-001", [31; 32], 999)
                .is_ok()
        });
        let ending = scope.spawn(|| {
            barrier.wait();
            journal
                .seal_never_dispatched("racing-001", [31; 32], 1001)
                .unwrap()
        });
        (sending.join().unwrap(), ending.join().unwrap())
    });
    assert_ne!(sent, fenced);
    assert_eq!(
        journal
            .seal_never_dispatched("racing-001", [31; 32], 1002)
            .unwrap(),
        fenced
    );
}

#[test]
fn cancellation_has_a_typed_namespace_not_a_generic_completion_shortcut() {
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[71; 32], &config, &cluster).unwrap();
    assert_eq!(record_id("cancel", "first").unwrap(), "cancel:first");
    assert!(journal.cancellation("first").unwrap().is_none());
    assert!(journal
        .save_stage("first", "cancel", &serde_json::json!({}), &intent(20))
        .is_err());
}

#[test]
fn journal_reopens_exact_intent_without_plaintext_or_new_randomness() {
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    let original = intent(21);
    let saved = journal.save_intent("client-001", &original).unwrap();
    let candidate = intent(22);
    let reused = journal.save_intent("client-001", &candidate).unwrap();
    assert_eq!(reused.order_wire, saved.order_wire);
    assert_eq!(reused.signing_key, original.signing_key);
    let bytes = fs::read(files.path()).unwrap();
    assert!(bytes.starts_with(b"QOMMOUT1"));
    let clear = serde_json::to_vec(&original).unwrap();
    assert!(!bytes.windows(clear.len()).any(|window| window == clear));
    assert!(!bytes
        .windows(b"CORPORATE-UNIT".len())
        .any(|w| w == b"CORPORATE-UNIT"));
    assert_eq!(
        fs::metadata(files.path()).unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(journal);
    let reopened =
        NativeCorporateJournal::open(files.path(), &[19; 32], &config, &cluster).unwrap();
    assert_eq!(
        reopened.intent("client-001").unwrap().unwrap().order_wire,
        original.order_wire
    );
}

#[test]
fn journal_rejects_wrong_key_context_and_changed_instruction_without_resetting() {
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    journal.save_intent("client-001", &intent(21)).unwrap();
    let before = fs::read(files.path()).unwrap();
    assert!(NativeCorporateJournal::open(files.path(), &[20; 32], &config, &cluster).is_err());
    let mut changed = config.clone();
    changed.defmi_id[0] ^= 1;
    assert!(NativeCorporateJournal::open(files.path(), &[19; 32], &changed, &cluster).is_err());
    let mut other = intent(22);
    other.input_digest[0] ^= 1;
    assert!(journal.save_intent("client-001", &other).is_err());
    assert!(journal.save_intent("../another-wallet", &other).is_err());
    assert_eq!(fs::read(files.path()).unwrap(), before);
}

#[test]
fn corrupted_journal_is_not_reinitialized() {
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    journal.save_intent("client-001", &intent(21)).unwrap();
    drop(journal);
    let mut raw = fs::read(files.path()).unwrap();
    let at = raw.len() - 1;
    raw[at] ^= 1;
    fs::write(files.path(), &raw).unwrap();
    assert!(NativeCorporateJournal::open(files.path(), &[19; 32], &config, &cluster).is_err());
    assert_eq!(fs::read(files.path()).unwrap(), raw);
}

#[test]
fn concurrent_preparers_adopt_one_immutable_intent() {
    let files = Files::new();
    let (config, cluster) = fixture();
    NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    let barrier = Arc::new(Barrier::new(4));
    let workers = (0..4)
        .map(|n| {
            let (config, cluster, path, barrier) = (
                config.clone(),
                cluster.clone(),
                files.path(),
                Arc::clone(&barrier),
            );
            thread::spawn(move || {
                let journal =
                    NativeCorporateJournal::open(path, &[19; 32], &config, &cluster).unwrap();
                barrier.wait();
                let saved = journal
                    .save_intent("concurrent-001", &intent(21 + n))
                    .unwrap();
                (saved.order_wire, saved.signing_key)
            })
        })
        .collect::<Vec<_>>();
    let results = workers
        .into_iter()
        .map(|w| w.join().unwrap())
        .collect::<Vec<_>>();
    assert!(results.iter().all(|r| r == &results[0]));
}

#[test]
fn ambiguous_earlier_request_blocks_overtaking_and_cannot_be_marked_complete_by_generic_stage() {
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    let first = intent(21);
    journal.save_intent("first", &first).unwrap();
    journal.save_intent("second", &intent(22)).unwrap();
    assert!(journal.require_turn("first").is_ok());
    assert!(journal.require_turn("second").is_err());
    assert!(journal
        .save_stage("first", "receipt", &true, &first)
        .is_err());
    assert!(journal.require_turn("second").is_err());
    drop(journal);
    let reopened =
        NativeCorporateJournal::open(files.path(), &[19; 32], &config, &cluster).unwrap();
    assert!(reopened.require_turn("second").is_err());
}

#[test]
fn funding_witness_survives_restart_and_invalid_scalars_fail_closed() {
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    let witness = FacilityWitness {
        facility_id: config.facility_id,
        sequence: 1,
        values: [60, 60, 0],
        blindings: [
            Scalar::from(7u64).to_bytes(),
            Scalar::from(2u64).to_bytes(),
            [0; 32],
        ],
    };
    journal
        .put_first::<FacilityWitness>(
            &format!("funding:{}:1", hex::encode(config.facility_id)),
            &witness,
            1,
            u64::MAX,
        )
        .unwrap();
    drop(journal);
    let reopened =
        NativeCorporateJournal::open(files.path(), &[19; 32], &config, &cluster).unwrap();
    let restored = reopened.latest_funding(&config).unwrap();
    assert_eq!(restored.facility_values, witness.values);
    assert_eq!(restored.facility_blindings, witness.blindings);
    let mut invalid = witness;
    invalid.blindings[0] = [255; 32];
    assert!(invalid.commitments().is_err());
}

#[test]
fn recovered_funding_is_immutable_and_invalid_input_cannot_poison_its_generation() {
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    let witness = FacilityWitness {
        facility_id: config.facility_id,
        sequence: 2,
        values: [80, 0, 40],
        blindings: [
            Scalar::from(8u64).to_bytes(),
            [0; 32],
            Scalar::ONE.to_bytes(),
        ],
    };
    let before = fs::read(files.path()).unwrap();
    let mut invalid = witness.clone();
    invalid.blindings[0] = [255; 32];
    assert!(journal.save_funding_witness(&invalid).is_err());
    assert_eq!(fs::read(files.path()).unwrap(), before);
    journal.save_funding_witness(&witness).unwrap();
    let canonical_bytes = fs::read(files.path()).unwrap();
    journal.save_funding_witness(&witness).unwrap();
    assert_eq!(fs::read(files.path()).unwrap(), canonical_bytes);
    let mut conflict = witness.clone();
    conflict.values[0] -= 1;
    assert!(journal.save_funding_witness(&conflict).is_err());
    assert_eq!(fs::read(files.path()).unwrap(), canonical_bytes);
    drop(journal);
    let reopened =
        NativeCorporateJournal::open(files.path(), &[19; 32], &config, &cluster).unwrap();
    let funding = reopened.latest_funding(&config).unwrap();
    assert_eq!(funding.facility_values, witness.values);
    assert_eq!(funding.facility_blindings, witness.blindings);
}

#[test]
fn claim_request_recovery_preserves_first_destination_and_signature_bytes() {
    use defmi::claim_redemption::NoteClaimRedemption;
    use defmi::note_chain::NoteOutput;
    use defmi::notes::{NoteLedger, Wallet};
    use zkfmi_zk::pedersen::Pedersen;
    let files = Files::new();
    let (config, cluster) = fixture();
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    let key = Pedersen::new(b"qomm:defmi:v1");
    let ledger = NoteLedger::new(key.clone(), 32);
    let wallet = Wallet::new(&mut rand::rngs::OsRng);
    let build_output = || {
        let note = ledger
            .build_note(
                &wallet.address,
                40,
                key.commit_u64(40, &Scalar::ONE),
                &Scalar::ONE,
                &mut rand::rngs::OsRng,
            )
            .expect("valid fixture note encryption");
        NoteOutput::from_note(&note, config.asset_id, [0; 32]).unwrap()
    };
    let claim_authorization = NoteClaimAuthorization::from_signer(
        [46; 32],
        1,
        u64::MAX,
        SigningKey::from_bytes(&[47; 64]).raw_hybrid_signer(),
    )
    .unwrap();
    // This unit tests durable bytes only; VM ownership verification is
    // covered by the real-signature DeFMI tests and live acceptance.
    let original = NoteClaimRedemption {
        version: defmi::claim_redemption::VERSION,
        domain: "unit-chain".into(),
        before_root: [41; 32],
        operation_id: [42; 32],
        claim_id: [43; 32],
        output: build_output(),
        authorization_key: claim_authorization.key_record().clone(),
        recipient_signature: vec![44; 64],
        authorization_signature: vec![44; 64 + zkfmi_crypto::suite::ML_DSA_65_SIG_BYTES],
    };
    let stored = journal.save_claim_redemption(&original).unwrap();
    assert_eq!(stored, original);
    let before = fs::read(files.path()).unwrap();
    let mut another = original.clone();
    another.output = build_output();
    another.recipient_signature = vec![45; 64];
    assert_eq!(journal.save_claim_redemption(&another).unwrap(), original);
    assert_eq!(fs::read(files.path()).unwrap(), before);
    let mut malformed = original.clone();
    malformed.claim_id = [0; 32];
    assert!(journal.save_claim_redemption(&malformed).is_err());
    assert_eq!(fs::read(files.path()).unwrap(), before);
    drop(journal);
    let reopened =
        NativeCorporateJournal::open(files.path(), &[19; 32], &config, &cluster).unwrap();
    assert_eq!(
        reopened
            .claim_redemption(original.claim_id)
            .unwrap()
            .unwrap(),
        original
    );
}

#[test]
fn saved_delivery_preserves_exact_ciphertexts_and_rejects_wrong_node_binding() {
    let (_config, cluster) = fixture();
    let order = SecretOrder::from_secret_wire(&intent(21).order_wire).unwrap();
    let keys: [NodeEncryptionKey; MPC_PARTIES] = cluster
        .nodes
        .iter()
        .map(|n| n.share_encryption_key.clone())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let bundle = EdgeOrderBundle::create(
        &order,
        [16; 32],
        [17; 32],
        &SigningKey::from_bytes(&[21; 64]),
        &keys,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let prepared = PreparedEdgeDelivery::from_bundle(bundle);
    let encoded = serde_json::to_vec(&prepared).unwrap();
    let mut restored: PreparedEdgeDelivery = serde_json::from_slice(&encoded).unwrap();
    restored.validate(&cluster, 100).unwrap();
    for ((_, old, old_key), (_, new, new_key)) in
        prepared.deliveries.iter().zip(&restored.deliveries)
    {
        assert_eq!(old.wire_digest(), new.wire_digest());
        assert_eq!(old_key.wire_digest(), new_key.wire_digest());
    }
    restored.deliveries[0].1.recipient = cluster.nodes[1].share_encryption_key.fingerprint();
    assert!(restored.validate(&cluster, 100).is_err());
    restored = serde_json::from_slice(&encoded).unwrap();
    restored.deliveries[0].0 = 7;
    assert!(restored.validate(&cluster, 100).is_err());
}

#[test]
fn a_missing_initialized_journal_never_becomes_an_empty_wallet() {
    let files = Files::new();
    let (config, cluster) = fixture();
    assert!(NativeCorporateJournal::open(files.path(), &[19; 32], &config, &cluster).is_err());
    let journal =
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).unwrap();
    journal.save_intent("client-001", &intent(21)).unwrap();
    assert!(
        NativeCorporateJournal::initialize(files.path(), &[19; 32], &config, &cluster).is_err()
    );
    drop(journal);
    fs::remove_file(files.path()).unwrap();
    assert!(NativeCorporateJournal::open(files.path(), &[19; 32], &config, &cluster).is_err());
    assert!(!files.path().exists());
}
