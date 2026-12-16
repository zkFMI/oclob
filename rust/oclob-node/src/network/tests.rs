
use super::*;
use oclob_core::application_crypto::SigningKey;
use oclob_core::{MpcBatchResult, MpcSlotResult, SecretOrder, Side, TimeInForce, MAX_MATCH_SLOTS};
use oclob_edge::{EdgeOrderBundle, NodeDecryptionKey, NodeEncryptionKey, MPC_PARTIES};
use oclob_mpc::public_output_digest;
use oclob_ordering::OrderingCommittee;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509NameBuilder, X509};
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;

#[test]
fn application_seed_restore_requires_both_independent_halves_without_regeneration() {
    let root =
        std::env::temp_dir().join(format!("oclob-application-key-{}", rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    let path = root.join("application-key.raw");
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    file.write_all(key.as_bytes()).unwrap();
    drop(file);
    let restored = SigningKey::from_bytes(&load_application_signing_seed(&path).unwrap());
    assert_eq!(restored.verifying_key(), key.verifying_key());
    let old = vec![23; 32];
    fs::write(&path, &old).unwrap();
    assert!(load_application_signing_seed(&path).is_err());
    assert_eq!(fs::read(&path).unwrap(), old);
    let missing = root.join("missing.raw");
    assert!(load_application_signing_seed(&missing).is_err());
    assert!(!missing.exists());
    fs::remove_dir_all(root).unwrap();
}

struct Files {
    root: PathBuf,
    ca: PathBuf,
    server_cert: PathBuf,
    server_key: PathBuf,
    participant_cert: PathBuf,
    participant_key: PathBuf,
    coordinator_cert: PathBuf,
    coordinator_key: PathBuf,
    settlement_cert: PathBuf,
    settlement_key: PathBuf,
    server_fingerprint: Digest32,
    participant_fingerprint: Digest32,
    coordinator_fingerprint: Digest32,
    settlement_fingerprint: Digest32,
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Transport-only peer: real mutual TLS and the pinned bounded codec,
/// Public reader separately proves a CA-only handshake, endpoint pin and
/// hostname checks. No fictional market data is used as financial evidence.
#[test]
fn public_depth_transport_requires_server_trust_but_no_corporate_key() {
    use crate::public_depth_network::{exchange, fetch, tls_context};
    let files = tls_files();
    let other_ca = tls_files();
    for case in 0..4 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let tls = tls_context(&files.server_cert, &files.server_key).unwrap();
        let missing_path = files.root.join("no-published-book.json");
        // No book is read, so no signature verification or financial
        // execution is claimed by this transport-only test.
        let cluster = ClusterPublicConfig {
            version: 3,
            deployment_crypto_policy: crate::deployment_policy::test_policy(),
            market_id: "transport-test".into(),
            program: "test".into(),
            settlement_release_threshold: 3,
            nodes: Vec::new(),
        };
        let for_server = cluster.clone();
        let server = thread::spawn(move || {
            exchange(
                listener.accept().unwrap().0,
                &tls,
                &missing_path,
                &for_server,
            )
        });
        let endpoint = crate::market_network::MarketEndpoint {
            host: "127.0.0.1".into(),
            port: address.port(),
            server_name: if case == 2 {
                "wrong.invalid"
            } else {
                "localhost"
            }
            .into(),
            certificate_sha256: if case == 1 {
                [99; 32]
            } else {
                files.server_fingerprint
            },
        };
        let failure = fetch(
            &endpoint,
            if case == 3 { &other_ca.ca } else { &files.ca },
            &cluster,
            0,
        )
        .unwrap_err();
        let outcome = server.join().unwrap();
        if case == 0 {
            assert_eq!(failure, "no finalized public book yet");
            outcome.unwrap();
        } else {
            assert!(outcome.is_err());
            assert_ne!(failure, "no finalized public book yet");
        }
    }
}

/// Transport-only peer: real mutual TLS and the pinned bounded codec,
/// but no financial state machine. Native Docker acceptance separately
/// verifies the actual DeFMI reads/writes and validator state.
fn private_admission_exchange_peer(
    files: &Files,
    replies: Vec<Option<serde_json::Value>>,
) -> (
    SocketAddr,
    JoinHandle<Vec<zkpi_committee::proof_party::ProofRequest>>,
) {
    use std::io::BufReader;
    use zkpi_committee::proof_party::{
        encode_bounded_response, read_bounded_request_line, ProofRequest, ProofResponse,
    };
    let tls = server_tls_context(&files.server_cert, &files.server_key, &files.ca).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let expected_peer = files.participant_fingerprint;
    let worker = thread::spawn(move || {
        let mut seen = Vec::new();
        for reply in replies {
            let until = std::time::Instant::now() + Duration::from_secs(5);
            let tcp = loop {
                match listener.accept() {
                    Ok((tcp, _)) => break tcp,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < until,
                            "missing fresh connection"
                        );
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("accept failed: {error}"),
                }
            };
            tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            tcp.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
            let tls = tls.acceptor.accept(tcp).unwrap();
            assert_eq!(
                certificate_fingerprint(&tls.ssl().peer_certificate().unwrap().to_der().unwrap()),
                expected_peer
            );
            let mut stream = BufReader::new(tls);
            let request: ProofRequest =
                serde_json::from_slice(&read_bounded_request_line(&mut stream).unwrap().unwrap())
                    .unwrap();
            let id = request.id;
            seen.push(request);
            if let Some(value) = reply {
                let response = ProofResponse {
                    id,
                    ok: true,
                    result: Some(value),
                    error: None,
                };
                stream
                    .get_mut()
                    .write_all(&encode_bounded_response(&response).unwrap())
                    .unwrap();
                stream.get_mut().write_all(b"\n").unwrap();
                stream.get_mut().flush().unwrap();
                // Deterministic: the client must end a successful exchange,
                // not keep the socket until an idle timeout or next call.
                assert!(read_bounded_request_line(&mut stream).unwrap().is_none());
            } else {
                // A request was received, but its reply is lost. No implicit
                // retry may turn this ambiguous outcome into a second write.
                let _ = stream.get_mut().shutdown();
                let _ = stream
                    .get_ref()
                    .get_ref()
                    .shutdown(std::net::Shutdown::Both);
            }
        }
        seen
    });
    (address, worker)
}

fn private_admission_client(
    files: &Files,
    address: SocketAddr,
) -> oclob_settlement::pretrade::PrivateAdmissionClient {
    oclob_settlement::pretrade::PrivateAdmissionClient::new(
        "127.0.0.1",
        address.port(),
        "localhost",
        zkpi_committee::node_service::client_ssl_context(
            &files.participant_cert,
            &files.participant_key,
            &files.ca,
        )
        .unwrap(),
        Duration::from_secs(3),
    )
    .unwrap()
}

#[test]
fn market_transport_pins_peer_enforces_participant_and_saves_before_ack() {
    use crate::market_journal::MarketJournal;
    use crate::market_network::{receive_connection, submit, MarketEndpoint, MarketServiceConfig};
    let files = tls_files();
    let (cluster, input, _) = crate::market_tests::fixture();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let tls = server_tls_context(&files.server_cert, &files.server_key, &files.ca).unwrap();
    let config = MarketServiceConfig {
        deployment_crypto_policy: cluster.deployment_crypto_policy.clone(),
        endpoint: MarketEndpoint {
            host: address.ip().to_string(),
            port: address.port(),
            server_name: "localhost".into(),
            certificate_sha256: files.server_fingerprint,
        },
        participants: vec![files.participant_fingerprint],
        journal: files.root.join("market.enc"),
        journal_key: files.root.join("unused-config-key"),
        base_asset: [1; 32],
        quote_asset: [2; 32],
    };
    let journal = Arc::new(
        MarketJournal::open(
            &files.root.join("market.enc"),
            &[31; 32],
            &config,
            &cluster,
            true,
        )
        .unwrap(),
    );
    let identity = ClientIdentityConfig {
        version: 2,
        tls_certificate: files.participant_cert.clone(),
        tls_private_key: files.participant_key.clone(),
        tls_ca: files.ca.clone(),
        application_signing_key: files.root.join("unused-transport-key"),
    };
    let endpoint = config.endpoint.clone();
    let server_journal = journal.clone();
    let server_cluster = cluster.clone();
    let worker = thread::spawn(move || {
        let mut exchanges = 0;
        for connection in listener.incoming().take(5) {
            let _ = receive_connection(
                connection.unwrap(),
                &tls,
                &config,
                &server_cluster,
                &server_journal,
            );
            exchanges += 1;
        }
        exchanges
    });
    submit(&endpoint, &identity, &input).unwrap();
    assert_eq!(
        journal.next().unwrap().unwrap().digest().unwrap(),
        input.digest().unwrap()
    );
    submit(&endpoint, &identity, &input).unwrap();
    let mut bad = input.clone();
    bad.signature[0] ^= 1;
    assert!(submit(&endpoint, &identity, &bad).is_err());
    let mut unauthorized = identity.clone();
    unauthorized.tls_certificate = files.coordinator_cert.clone();
    unauthorized.tls_private_key = files.coordinator_key.clone();
    assert!(submit(&endpoint, &unauthorized, &input).is_err());
    let mut wrong_pin = endpoint;
    wrong_pin.certificate_sha256 = [0; 32];
    assert!(submit(&wrong_pin, &identity, &input).is_err());
    assert_eq!(worker.join().unwrap(), 5);
    assert_eq!(
        journal.next().unwrap().unwrap().digest().unwrap(),
        input.digest().unwrap()
    );
}

#[test]
fn private_admission_clones_open_fresh_connections_after_success() {
    let files = tls_files();
    let value = serde_json::json!({"scope": "transport-unit-only"});
    let (address, worker) =
        private_admission_exchange_peer(&files, vec![Some(value.clone()), Some(value.clone())]);
    let client = private_admission_client(&files, address);
    assert_eq!(client.call("scope", serde_json::json!({})).unwrap(), value);
    assert_eq!(
        client.clone().call("scope", serde_json::json!({})).unwrap(),
        value
    );
    let seen = worker.join().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|request| request.method == "scope"));
    assert!(seen[0].id < seen[1].id);
}

#[test]
fn private_admission_lost_reply_requires_explicit_recovery_without_replay() {
    let files = tls_files();
    let recovered = serde_json::json!({"finalized": "transport-unit-only"});
    let mandate = serde_json::json!({"same_mandate": "unit"});
    let (address, worker) =
        private_admission_exchange_peer(&files, vec![None, Some(recovered.clone())]);
    let client = private_admission_client(&files, address);
    assert!(client.call("reserve", mandate.clone()).is_err());
    assert_eq!(
        client.call("recover_reservation", mandate.clone()).unwrap(),
        recovered
    );
    let seen = worker.join().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].method, "reserve");
    assert_eq!(seen[1].method, "recover_reservation");
    assert!(seen.iter().all(|request| request.params == mandate));
    assert!(seen[0].id < seen[1].id);
}

#[test]
fn fixed_records_reject_corruption_and_do_not_expose_length() {
    let request = NodeRequest::Status;
    let mut encoded = encode_record::<_, REQUEST_RECORD_BYTES>(REQUEST_MAGIC, &request).unwrap();
    assert_eq!(encoded.len(), REQUEST_RECORD_BYTES);
    let _: NodeRequest = decode_record(REQUEST_MAGIC, &encoded).unwrap();
    encoded[20] ^= 1;
    assert!(decode_record::<NodeRequest>(REQUEST_MAGIC, &encoded).is_err());
}

#[test]
fn participant_delivers_only_one_nodes_ciphertext_over_mutual_tls() {
    let files = tls_files();
    let node_keys: [NodeDecryptionKey; MPC_PARTIES] =
        std::array::from_fn(|_| NodeDecryptionKey::generate().unwrap());
    let public_keys: [NodeEncryptionKey; MPC_PARTIES] =
        std::array::from_fn(|party| node_keys[party].public_key().unwrap());
    let participant_signer = SigningKey::from_bytes(&[7; 64]);
    let one_time_order_signer = SigningKey::from_bytes(&[10; 64]);
    let coordinator_signer = SigningKey::from_bytes(&[8; 64]);
    let receipt_signer = SigningKey::from_bytes(&[9; 64]);
    let ordering_keys = (1_u16..=7)
        .map(|node_id| {
            let key = if node_id == 1 {
                receipt_signer.verifying_key()
            } else {
                SigningKey::from_bytes(&[node_id as u8 + 20; 64]).verifying_key()
            };
            (node_id, key)
        })
        .collect();
    let principals = vec![
        Principal {
            certificate_sha256: files.participant_fingerprint,
            role: PeerRole::Participant,
            application_key: participant_signer.verifying_key().to_bytes(),
        },
        Principal {
            certificate_sha256: files.coordinator_fingerprint,
            role: PeerRole::Coordinator,
            application_key: coordinator_signer.verifying_key().to_bytes(),
        },
    ];
    let store_path = files.root.join("shares.bin");
    let store = NodeShareStore::open(&store_path, 0, node_keys[0].clone()).unwrap();
    let server = NodeRpcServer::start(
        "127.0.0.1:0".parse().unwrap(),
        server_tls_context(&files.server_cert, &files.server_key, &files.ca).unwrap(),
        principals,
        store,
        receipt_signer.clone(),
        CommitteePolicy::seven_node(),
        ordering_keys,
        None,
        8,
        Duration::from_secs(5),
        Duration::from_millis(1),
    )
    .unwrap();
    let endpoint = NodeEndpoint {
        party: 0,
        host: "127.0.0.1".into(),
        port: server.address().port(),
        server_name: "localhost".into(),
        certificate_sha256: files.server_fingerprint,
        receipt_verifying_key: receipt_signer.verifying_key().to_bytes(),
    };
    let participant = NodeRpcClient::new(
        endpoint.clone(),
        client_tls_context(&files.participant_cert, &files.participant_key, &files.ca).unwrap(),
        Duration::from_secs(5),
    )
    .unwrap();
    let coordinator = NodeRpcClient::new(
        endpoint,
        client_tls_context(&files.coordinator_cert, &files.coordinator_key, &files.ca).unwrap(),
        Duration::from_secs(5),
    )
    .unwrap();
    let order = SecretOrder::new(
        "JGB10Y-JPY",
        Side::Sell,
        100,
        40,
        TimeInForce::GoodTilCancelled,
        2_000_000_000,
        [1; 32],
        [2; 32],
        [3; 32],
    )
    .unwrap();
    let bundle = EdgeOrderBundle::create(
        &order,
        [4; 32],
        [5; 32],
        &one_time_order_signer,
        &public_keys,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let manifest = bundle.manifest().clone();
    assert_ne!(
        manifest.signer,
        participant_signer.verifying_key().to_bytes()
    );
    let deliveries = bundle.into_deliveries();
    let delivery = deliveries[0].1.clone();
    let capability_key_delivery = deliveries[0].2.clone();
    let order_share_digest = delivery.wire_digest();
    let capability_key_share_digest = capability_key_delivery.wire_digest();
    let first = participant
        .ingest(
            manifest.clone(),
            delivery.clone(),
            capability_key_delivery.clone(),
        )
        .unwrap();
    first
        .verify(
            &manifest,
            0,
            order_share_digest,
            capability_key_share_digest,
            &receipt_signer.verifying_key(),
        )
        .unwrap();
    assert_eq!(first.generation, 1);
    assert_eq!(
        participant
            .ingest(manifest.clone(), delivery, capability_key_delivery)
            .unwrap(),
        first
    );
    assert_eq!(coordinator.status().unwrap().record_count, 1);
    let vote = coordinator
        .vote(
            "JGB10Y-JPY",
            1,
            first.order_commitment,
            [0; 32],
            2_000_000_000,
        )
        .unwrap();
    assert_eq!(vote.node_id, 1);
    assert!(participant.status().is_err());
    drop(server);
    let mut reopened = NodeShareStore::open(&store_path, 0, node_keys[0].clone()).unwrap();
    let saved = fs::read(&store_path).unwrap();
    assert!(reopened.status().unwrap().generation > first.generation);
    assert_eq!(
        reopened
            .admission_receipt(&manifest, &receipt_signer)
            .unwrap(),
        first
    );
    assert_eq!(fs::read(&store_path).unwrap(), saved);
    assert!(reopened
        .admission_receipt(&manifest, &SigningKey::from_bytes(&[99; 64]))
        .is_err());
    for offset in [14 + 1984, 14 + 1984 + 64] {
        let mut corrupt = first.clone();
        corrupt.signature[offset] ^= 1;
        reopened
            .state
            .records
            .get_mut(&manifest.commitment.hex())
            .unwrap()
            .admission_receipt = Some(corrupt);
        reopened.persist().unwrap();
        let encoded = fs::read(&store_path).unwrap();
        let mut restored = NodeShareStore::open(&store_path, 0, node_keys[0].clone()).unwrap();
        assert!(restored
            .admission_receipt(&manifest, &receipt_signer)
            .is_err());
        assert_eq!(fs::read(&store_path).unwrap(), encoded);
    }
}

#[test]
fn settlement_role_releases_only_the_completed_rounds_bound_key_share() {
    let files = tls_files();
    let now = unix_seconds().unwrap();
    let node_keys: [NodeDecryptionKey; MPC_PARTIES] =
        std::array::from_fn(|_| NodeDecryptionKey::generate().unwrap());
    let public_keys: [NodeEncryptionKey; MPC_PARTIES] =
        std::array::from_fn(|party| node_keys[party].public_key().unwrap());
    let participant_signer = SigningKey::from_bytes(&[51; 64]);
    let coordinator_signer = SigningKey::from_bytes(&[52; 64]);
    let settlement_signer = SigningKey::from_bytes(&[53; 64]);
    let receipt_signer = SigningKey::from_bytes(&[1; 64]);
    let order = SecretOrder::new(
        "JGB10Y-JPY",
        Side::Sell,
        100,
        40,
        TimeInForce::GoodTilCancelled,
        now + 600,
        [54; 32],
        [55; 32],
        [56; 32],
    )
    .unwrap();
    let bundle = EdgeOrderBundle::create(
        &order,
        [57; 32],
        [58; 32],
        &participant_signer,
        &public_keys,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let manifest = bundle.manifest().clone();
    let deliveries = bundle.into_deliveries();
    let mut committee = OrderingCommittee::deterministic_for_demo().unwrap();
    let certificate = committee
        .certify("JGB10Y-JPY", manifest.commitment, now + 120, now)
        .unwrap();
    let plan = RoundPlan::sign(certificate, vec![], now, now + 120, &coordinator_signer).unwrap();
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
    let output = public_output_digest(&result);
    let store_path = files.root.join("release-shares.bin");
    let mut store = NodeShareStore::open(&store_path, 0, node_keys[0].clone()).unwrap();
    store
        .ingest(
            manifest.clone(),
            deliveries[0].1.clone(),
            deliveries[0].2.clone(),
            now,
        )
        .unwrap();
    let generation = store.status().unwrap().generation;
    store
        .record_completed_round(
            NodeExecutionReceipt {
                version: 2,
                party: 0,
                round_id: plan.round_id,
                generation,
                round_commitment: [59; 32],
                program_sha256: [60; 32],
                artifact_sha256: [61; 32],
                private_parent_digest: [62; 32],
                private_state_sha256: [63; 32],
                public_output_sha256: output,
                result,
                execution_ms: 1,
                depth_attestation: None,
                signer: receipt_signer.verifying_key().to_bytes(),
                signature: vec![62; 64],
            }
            .signed_fixture(&receipt_signer),
        )
        .unwrap();
    let ordering_keys = committee.verifying_keys();
    let principals = vec![
        Principal {
            certificate_sha256: files.coordinator_fingerprint,
            role: PeerRole::Coordinator,
            application_key: coordinator_signer.verifying_key().to_bytes(),
        },
        Principal {
            certificate_sha256: files.settlement_fingerprint,
            role: PeerRole::Settlement,
            application_key: settlement_signer.verifying_key().to_bytes(),
        },
    ];
    let server = NodeRpcServer::start(
        "127.0.0.1:0".parse().unwrap(),
        server_tls_context(&files.server_cert, &files.server_key, &files.ca).unwrap(),
        principals,
        store,
        receipt_signer.clone(),
        CommitteePolicy::seven_node(),
        ordering_keys,
        None,
        8,
        Duration::from_secs(5),
        Duration::from_millis(1),
    )
    .unwrap();
    let endpoint = NodeEndpoint {
        party: 0,
        host: "127.0.0.1".into(),
        port: server.address().port(),
        server_name: "localhost".into(),
        certificate_sha256: files.server_fingerprint,
        receipt_verifying_key: receipt_signer.verifying_key().to_bytes(),
    };
    let settlement = NodeRpcClient::new(
        endpoint.clone(),
        client_tls_context(&files.settlement_cert, &files.settlement_key, &files.ca).unwrap(),
        Duration::from_secs(5),
    )
    .unwrap();
    let coordinator = NodeRpcClient::new(
        endpoint,
        client_tls_context(&files.coordinator_cert, &files.coordinator_key, &files.ca).unwrap(),
        Duration::from_secs(5),
    )
    .unwrap();

    let release = settlement
        .release_capability_key_share(&manifest, plan.clone(), manifest.commitment, output, now)
        .unwrap();
    release
        .verify(
            &manifest,
            &plan,
            output,
            0,
            &receipt_signer.verifying_key(),
            now,
        )
        .unwrap();
    assert!(settlement
        .release_capability_key_share(&manifest, plan.clone(), manifest.commitment, [63; 32], now,)
        .is_err());
    assert!(coordinator
        .release_capability_key_share(&manifest, plan.clone(), manifest.commitment, output, now,)
        .is_err());
    assert!(settlement.execute(plan).is_err());
    assert!(settlement.status().is_err());
}

fn tls_files() -> Files {
    let root = std::env::temp_dir().join(format!(
        "oclob-node-tls-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    fs::create_dir_all(&root).unwrap();
    let (ca_key, ca_cert) = make_ca();
    let (server_key, server_cert) = make_leaf(&ca_key, &ca_cert, "localhost", true);
    let (participant_key, participant_cert) = make_leaf(&ca_key, &ca_cert, "participant", false);
    let (coordinator_key, coordinator_cert) = make_leaf(&ca_key, &ca_cert, "coordinator", false);
    let (settlement_key, settlement_cert) = make_leaf(&ca_key, &ca_cert, "settlement", false);
    let ca = root.join("ca.pem");
    let server_cert_path = root.join("server.pem");
    let server_key_path = root.join("server-key.pem");
    let participant_cert_path = root.join("participant.pem");
    let participant_key_path = root.join("participant-key.pem");
    let coordinator_cert_path = root.join("coordinator.pem");
    let coordinator_key_path = root.join("coordinator-key.pem");
    let settlement_cert_path = root.join("settlement.pem");
    let settlement_key_path = root.join("settlement-key.pem");
    fs::write(&ca, ca_cert.to_pem().unwrap()).unwrap();
    write_private(&server_key_path, &server_key);
    fs::write(&server_cert_path, server_cert.to_pem().unwrap()).unwrap();
    write_private(&participant_key_path, &participant_key);
    fs::write(&participant_cert_path, participant_cert.to_pem().unwrap()).unwrap();
    write_private(&coordinator_key_path, &coordinator_key);
    fs::write(&coordinator_cert_path, coordinator_cert.to_pem().unwrap()).unwrap();
    write_private(&settlement_key_path, &settlement_key);
    fs::write(&settlement_cert_path, settlement_cert.to_pem().unwrap()).unwrap();
    Files {
        root,
        ca,
        server_cert: server_cert_path,
        server_key: server_key_path,
        participant_cert: participant_cert_path,
        participant_key: participant_key_path,
        coordinator_cert: coordinator_cert_path,
        coordinator_key: coordinator_key_path,
        settlement_cert: settlement_cert_path,
        settlement_key: settlement_key_path,
        server_fingerprint: certificate_fingerprint(&server_cert.to_der().unwrap()),
        participant_fingerprint: certificate_fingerprint(&participant_cert.to_der().unwrap()),
        coordinator_fingerprint: certificate_fingerprint(&coordinator_cert.to_der().unwrap()),
        settlement_fingerprint: certificate_fingerprint(&settlement_cert.to_der().unwrap()),
    }
}

fn write_private(path: &Path, key: &PKey<Private>) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(&key.private_key_to_pem_pkcs8().unwrap())
        .unwrap();
}

fn make_ca() -> (PKey<Private>, X509) {
    let key = zkfmi_crypto::tls::generate_authentication_key().unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "OCLOB test CA")
        .unwrap();
    let name = name.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    set_serial(&mut builder);
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    builder
        .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
    builder.sign(&key, MessageDigest::null()).unwrap();
    (key, builder.build())
}

fn make_leaf(
    ca_key: &PKey<Private>,
    ca_cert: &X509,
    name: &str,
    server: bool,
) -> (PKey<Private>, X509) {
    let key = zkfmi_crypto::tls::generate_authentication_key().unwrap();
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_nid(Nid::COMMONNAME, name).unwrap();
    let subject = subject.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    set_serial(&mut builder);
    builder.set_subject_name(&subject).unwrap();
    builder.set_issuer_name(ca_cert.subject_name()).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    builder
        .append_extension(BasicConstraints::new().critical().build().unwrap())
        .unwrap();
    builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .build()
                .unwrap(),
        )
        .unwrap();
    let extension = if server {
        ExtendedKeyUsage::new()
            .server_auth()
            .client_auth()
            .build()
            .unwrap()
    } else {
        ExtendedKeyUsage::new().client_auth().build().unwrap()
    };
    builder.append_extension(extension).unwrap();
    if server {
        let san = SubjectAlternativeName::new()
            .dns("localhost")
            .ip("127.0.0.1")
            .build(&builder.x509v3_context(Some(ca_cert), None))
            .unwrap();
        builder.append_extension(san).unwrap();
    }
    builder.sign(ca_key, MessageDigest::null()).unwrap();
    (key, builder.build())
}

fn set_serial(builder: &mut openssl::x509::X509Builder) {
    let mut serial = BigNum::new().unwrap();
    serial.rand(159, MsbOption::MAYBE_ZERO, false).unwrap();
    builder
        .set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
}
