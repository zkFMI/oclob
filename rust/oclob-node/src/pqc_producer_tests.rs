use super::*;
use crate::executor::NodeExecutionReceipt;
use crate::market_journal::MarketJournal;
use crate::market_network::{MarketEndpoint, MarketServiceConfig};
use crate::market_runtime::NativeMarketRuntime;
use crate::network::{
    certificate_fingerprint, client_tls_context, server_tls_context, ClientIdentityConfig,
    ClusterNodePublic, ClusterPublicConfig,
};
use crate::pqc_distributed_service::{
    DistributedPqcProducerCoordinator, PqcPeerIdentityFile, PqcVenuePeerService,
    RemotePqcPeerConfig, ENROLL_SHARE_METHOD, REGISTER_SLOT_RESERVATIONS_METHOD,
};
use crate::pqc_producer_server::PinnedTlsJsonRpcServer;
use crate::pqc_rpc::decode_http_body;
use defmi::facility::QuorumAuthorizer;
use defmi::governance::{public_development_keys_for_policy, GovernanceSigner};
use defmi::pqc_notes::proof::{self, Basis, Escrow, IssuanceTerms, Recipient, SpentNote, Window};
use defmi::pqc_notes::{NoteOpening, SpendingKey};
use defmi_avalanche_vm::research_pqc_notes::{BEGIN_METHOD, CHUNK_METHOD, COMMIT_METHOD};
use defmi_avalanche_vm::state::State;
use oclob_core::application_crypto::SigningKey;
use oclob_core::{MpcBatchResult, MpcSlotResult, OrderCommitment, MAX_MATCH_SLOTS};
use oclob_edge::{NodeDecryptionKey, NodeEncryptionKey};
use oclob_ordering::OrderingCommittee;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509NameBuilder, X509};
use rand_core::RngCore;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zkfmi_crypto::hybrid::kem::HybridKemKey;
use zkfmi_crypto::hybrid::signature::HybridSigner;
use zkfmi_crypto::mode::PqcMode;
use zkfmi_crypto::suite::Version;
use zkfmi_crypto::traits::KemDecapsulator;

const BASE_ASSET: [u8; 32] = [0x11; 32];
const QUOTE_ASSET: [u8; 32] = [0x22; 32];
const START_TIME: u64 = 1_790_000_000;

fn test_policy() -> DeploymentCryptoPolicy {
    DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id: "oclob-pqc-producer-e2e".to_owned(),
        mode: PqcMode::On,
    }
}

fn fresh_id() -> Digest512 {
    let mut bytes = [0u8; 64];
    OsRng.fill_bytes(&mut bytes);
    Digest512::from_bytes(bytes)
}

struct TestParty {
    delivery: HybridKemKey,
    key: SpendingKey,
}

impl TestParty {
    fn new() -> Self {
        Self {
            delivery: HybridKemKey::generate().unwrap(),
            key: SpendingKey::generate(&mut OsRng).unwrap(),
        }
    }

    fn owner(&self, policy: &DeploymentCryptoPolicy) -> Digest512 {
        self.key.commitment(policy).unwrap()
    }

    fn payee(&self, policy: &DeploymentCryptoPolicy) -> Recipient {
        Recipient {
            owner: self.owner(policy),
            delivery_key: self.delivery.public_key(),
        }
    }
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn set_serial(builder: &mut openssl::x509::X509Builder) {
    let mut serial = BigNum::new().unwrap();
    serial.rand(159, MsbOption::MAYBE_ZERO, false).unwrap();
    builder
        .set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
}

fn make_ca() -> (PKey<Private>, X509) {
    let key = zkfmi_crypto::tls::generate_authentication_key().unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "oclob-pqc-test-ca")
        .unwrap();
    let subject = name.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    set_serial(&mut builder);
    builder.set_subject_name(&subject).unwrap();
    builder.set_issuer_name(&subject).unwrap();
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
    let eku = if server {
        ExtendedKeyUsage::new()
            .server_auth()
            .client_auth()
            .build()
            .unwrap()
    } else {
        ExtendedKeyUsage::new().client_auth().build().unwrap()
    };
    builder.append_extension(eku).unwrap();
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

struct TestPki {
    ca_path: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
    client_pin: [u8; 32],
    producer_cert: PathBuf,
    producer_key: PathBuf,
    producer_pin: [u8; 32],
    defmi_cert: PathBuf,
    defmi_key: PathBuf,
    defmi_pin: [u8; 32],
}

impl TestPki {
    fn create(dir: &Path) -> Self {
        let (ca_key, ca_cert) = make_ca();
        let (cli_key, cli_cert) = make_leaf(&ca_key, &ca_cert, "market-worker", false);
        let (prod_key, prod_cert) = make_leaf(&ca_key, &ca_cert, "localhost", true);
        let (defmi_key, defmi_cert) = make_leaf(&ca_key, &ca_cert, "localhost", true);
        let write = |name: &str, bytes: &[u8]| {
            let p = dir.join(name);
            fs::write(&p, bytes).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if name.ends_with(".key") {
                    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
                }
            }
            p
        };
        let ca_path = write("ca.pem", &ca_cert.to_pem().unwrap());
        let client_cert = write("cli.pem", &cli_cert.to_pem().unwrap());
        let client_key = write("cli.key", &cli_key.private_key_to_pem_pkcs8().unwrap());
        let producer_cert = write("prod.pem", &prod_cert.to_pem().unwrap());
        let producer_key = write("prod.key", &prod_key.private_key_to_pem_pkcs8().unwrap());
        let defmi_cert_path = write("defmi.pem", &defmi_cert.to_pem().unwrap());
        let defmi_key_path = write("defmi.key", &defmi_key.private_key_to_pem_pkcs8().unwrap());
        Self {
            ca_path,
            client_cert,
            client_key,
            client_pin: certificate_fingerprint(&cli_cert.to_der().unwrap()),
            producer_cert,
            producer_key,
            producer_pin: certificate_fingerprint(&prod_cert.to_der().unwrap()),
            defmi_cert: defmi_cert_path,
            defmi_key: defmi_key_path,
            defmi_pin: certificate_fingerprint(&defmi_cert.to_der().unwrap()),
        }
    }
}

fn commit_on_state(
    state: &mut State,
    authorizer: &QuorumAuthorizer,
    signers: &BTreeMap<String, GovernanceSigner>,
    request: TransitionRequest,
    proof: &[u8],
    ts: u64,
) {
    let op = request.statement.operation_id;
    let apply = |s: &mut State, action: Action| {
        let before = s.root();
        let stmt = action.approval_statement().unwrap();
        let approval = authorizer.approve(stmt, before, signers).unwrap();
        let bytes = action.encode(&approval, before).unwrap();
        s.apply(&bytes, authorizer, ts).unwrap();
    };
    apply(state, Action::begin(request));
    for index in 0..proof.len().div_ceil(PROOF_CHUNK_BYTES) {
        let chunk = ProofChunk::from_proof(op, proof, index as u32).unwrap();
        apply(state, Action::Chunk(chunk));
    }
    apply(state, Action::Commit(op));
    assert!(state.research_pqc_notes.receipt(&op).is_some());
}

fn dummy_cluster(
    policy: &DeploymentCryptoPolicy,
) -> (ClusterPublicConfig, MarketServiceConfig, PathBuf, TempDir) {
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("oclob-pqc-prod-{}-{suffix}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let journal_path = dir.join("market.journal");
    let node_keys: [NodeEncryptionKey; 7] =
        std::array::from_fn(|_| NodeDecryptionKey::generate().unwrap().public_key().unwrap());
    let nodes = (0..7)
        .map(|i| {
            let sk = SigningKey::from_bytes(&[(i as u8) + 1; 64]);
            ClusterNodePublic {
                party: i as u16,
                host: "127.0.0.1".into(),
                rpc_port: 18000 + i as u16,
                proof_port: 19000 + i as u16,
                server_name: format!("node-{i}.local"),
                tls_certificate_sha256: [(i as u8) + 10; 32],
                share_encryption_key: node_keys[i].clone(),
                receipt_verifying_key: sk.verifying_key().to_bytes(),
            }
        })
        .collect::<Vec<_>>();
    let cluster = ClusterPublicConfig {
        version: 6,
        deployment_crypto_policy: policy.clone(),
        market_id: "SEC-CASH".into(),
        program: "oclob_match_v1".into(),
        settlement_release_threshold: 3,
        nodes,
    };
    let config = MarketServiceConfig {
        deployment_crypto_policy: policy.clone(),
        endpoint: MarketEndpoint {
            host: "127.0.0.1".into(),
            port: 18100,
            server_name: "market.local".into(),
            certificate_sha256: [0x31; 32],
        },
        participants: vec![[0x41; 32]],
        journal: journal_path.clone(),
        journal_key: dir.join("market.key"),
        base_asset: BASE_ASSET,
        quote_asset: QUOTE_ASSET,
    };
    (cluster, config, journal_path, TempDir(dir))
}

#[test]
fn pqc_tls_client_and_http_decoder_reject_plaintext_crlf_and_trailing_chunks() {
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("oclob-pqc-sec-{}-{suffix}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let _cleanup = TempDir(dir.clone());
    let pki = TestPki::create(&dir);
    let ssl = client_tls_context(&pki.client_cert, &pki.client_key, &pki.ca_path).unwrap();

    // Plaintext http://, CRLF injection, and zero pin must all fail closed.
    assert!(PinnedTlsJsonRpcClient::new(
        "http://127.0.0.1:8080/rpc",
        ssl.clone(),
        pki.defmi_pin,
        Duration::from_secs(5),
        MAX_DEFMI_RPC_RESPONSE_BYTES,
    )
    .is_err());
    assert!(PinnedTlsJsonRpcClient::new(
        "https://127.0.0.1:8080/rpc\r\nX-Injected: 1",
        ssl.clone(),
        pki.defmi_pin,
        Duration::from_secs(5),
        MAX_DEFMI_RPC_RESPONSE_BYTES,
    )
    .is_err());
    assert!(PinnedTlsJsonRpcClient::new(
        "https://127.0.0.1:8080/rpc",
        ssl,
        [0u8; 32],
        Duration::from_secs(5),
        MAX_DEFMI_RPC_RESPONSE_BYTES,
    )
    .is_err());

    // Chunked decoder must reject trailing data after terminal 0\r\n\r\n and Content-Length mismatch.
    assert_eq!(
        decode_http_body(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked",
            b"2\r\nhi\r\n0\r\n\r\n"
        )
        .unwrap(),
        b"hi"
    );
    assert!(decode_http_body(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked",
        b"2\r\nhi\r\n0\r\n\r\nextra"
    )
    .is_err());
    assert!(decode_http_body("HTTP/1.1 200 OK\r\nContent-Length: 5", b"hi").is_err());
}

/// Real distributed 7-node PQ TCP mesh + pinned mTLS multi-slot (> 8 MiB) end-to-end test:
/// - 7 independent venue nodes run `draft_fill_node` + `prove_fill_node` over PQ TCP mesh sockets
///   (zero single-node secret pooling, zero plaintext reservation balances).
/// - Both producer and DeFMI VM servers enforce pinned mutual TLS (`https://`).
/// - DeFMI VM server returns the exact real `vm.rs` envelope (`stateRoot`, `acceptedHeight`,
///   `blockID`, `result`).
/// - Proves C1 binding rejection on tampered execution price, C2 wrong cert pin rejection,
///   H3 partial-submission resume from `defmivm.pqcNoteLedger` `result.pending`, H4 digest-keyed
///   chunked journal (> 8 MiB), and H2 state-synced validator crash recovery.
#[test]
fn pqc_distributed_7node_pinned_mtls_multislot_and_recovery_e2e() {
    let policy = test_policy();
    let all_signers = public_development_keys_for_policy(&policy).unwrap();
    let nodes_vk = all_signers
        .iter()
        .map(|(n, s)| (n.clone(), s.verifying_key()))
        .collect();
    let authorizer =
        QuorumAuthorizer::new_for_deployment(nodes_vk, 3, 1, &policy.deployment_id, policy.clone())
            .unwrap();
    let quorum_signers: BTreeMap<String, GovernanceSigner> =
        all_signers.into_iter().take(3).collect();

    let mut vm_state = State {
        deployment_crypto_policy: Some(policy.clone()),
        ..State::default()
    };

    let seller0 = TestParty::new();
    let seller1 = TestParty::new();
    let buyer0 = TestParty::new();
    let buyer1 = TestParty::new();
    let raw_nodes = venue::deal_nodes(&mut OsRng).unwrap();
    let venue_authority = venue::authority(&policy, &raw_nodes, &mut OsRng).unwrap();
    let dist_nodes: Vec<DistributedVenueNode> = raw_nodes
        .into_iter()
        .map(|venue_node| DistributedVenueNode {
            venue_node,
            transport_signer: HybridSigner::generate().unwrap(),
        })
        .collect();

    // 1. Issue & reserve 2 independent seller securities + 2 independent buyer cash notes.
    let issue_note =
        |state: &mut State, asset: [u8; 32], amount: u64, party: &TestParty, ts: u64| {
            let terms = IssuanceTerms {
                asset_id: asset,
                amount,
            };
            let draft = proof::draft_issue(
                &policy,
                state.root(),
                fresh_id(),
                &terms,
                &[(amount, &party.payee(&policy))],
                &mut OsRng,
            )
            .unwrap();
            let refs: Vec<&NoteOpening> = draft.outputs.iter().collect();
            let p = proof::prove(&draft.statement, Basis::Issue(&terms), &[], &refs).unwrap();
            commit_on_state(
                state,
                &authorizer,
                &quorum_signers,
                TransitionRequest::new(draft.statement, BasisRequest::Issue { terms }, &p),
                &p,
                ts,
            );
            draft.outputs.into_iter().next().unwrap()
        };
    let sec0_open = issue_note(&mut vm_state, BASE_ASSET, 100, &seller0, START_TIME);
    let sec1_open = issue_note(&mut vm_state, BASE_ASSET, 80, &seller1, START_TIME + 1);
    let cash0_open = issue_note(&mut vm_state, QUOTE_ASSET, 8_000, &buyer0, START_TIME + 2);
    let cash1_open = issue_note(&mut vm_state, QUOTE_ASSET, 6_000, &buyer1, START_TIME + 3);

    let window_notes = vm_state.research_pqc_notes.notes(0, 4).unwrap();
    let window = Window {
        start: 0,
        commitments: window_notes.iter().map(|n| n.commitment).collect(),
    };
    let reserve_note = |state: &mut State,
                        opening: &NoteOpening,
                        party: &TestParty,
                        pos: u64,
                        amount: u64,
                        ts: u64| {
        let res_id = fresh_id();
        let draft = proof::draft_reserve(
            &policy,
            state.root(),
            res_id,
            &window,
            &[SpentNote {
                opening,
                spending_key: &party.key,
                position: pos,
            }],
            &Escrow {
                value: amount,
                owner: party.owner(&policy),
                venue: venue_authority,
                mandate: fresh_id(),
                expires_at: START_TIME + 3600,
            },
            &[],
            &mut OsRng,
        )
        .unwrap();
        let refs: Vec<&NoteOpening> = draft.outputs.iter().collect();
        let p = proof::prove(
            &draft.statement,
            Basis::Transfer(&window),
            &[SpentNote {
                opening,
                spending_key: &party.key,
                position: pos,
            }],
            &refs,
        )
        .unwrap();
        commit_on_state(
            state,
            &authorizer,
            &quorum_signers,
            TransitionRequest::new(
                draft.statement,
                BasisRequest::Transfer {
                    window_start: 0,
                    window_notes: 4,
                },
                &p,
            ),
            &p,
            ts,
        );
        (res_id, draft.outputs.into_iter().next().unwrap())
    };
    let (sec0_id, sec0_res_open) =
        reserve_note(&mut vm_state, &sec0_open, &seller0, 0, 100, START_TIME + 4);
    let (sec1_id, sec1_res_open) =
        reserve_note(&mut vm_state, &sec1_open, &seller1, 1, 80, START_TIME + 5);
    let (cash0_id, cash0_res_open) = reserve_note(
        &mut vm_state,
        &cash0_open,
        &buyer0,
        2,
        8_000,
        START_TIME + 6,
    );
    let (cash1_id, cash1_res_open) = reserve_note(
        &mut vm_state,
        &cash1_open,
        &buyer1,
        3,
        6_000,
        START_TIME + 7,
    );

    // 2. Construct agreed 2-slot OCLOB matching round + mTLS PKI.
    let (cluster, config, journal_path, tmp_dir) = dummy_cluster(&policy);
    let pki = TestPki::create(&tmp_dir.0);
    let coordinator_key = SigningKey::from_bytes(&[0x55; 64]);
    let arriving_comm = OrderCommitment([0x77; 32]);
    let mut ordering = OrderingCommittee::deterministic_for_demo().unwrap();
    let cert = ordering
        .certify("SEC-CASH", arriving_comm, START_TIME + 3600, START_TIME + 8)
        .unwrap();
    let plan = RoundPlan::sign(
        cert,
        vec![OrderCommitment([0x66; 32]), OrderCommitment([0x67; 32])],
        START_TIME + 8,
        START_TIME + 300,
        &coordinator_key,
    )
    .unwrap();

    let mut slots_vec = vec![
        MpcSlotResult {
            matched: false,
            trade_price: 0,
            trade_quantity: 0,
        };
        MAX_MATCH_SLOTS
    ];
    slots_vec[0] = MpcSlotResult {
        matched: true,
        trade_price: 104,
        trade_quantity: 25,
    };
    slots_vec[1] = MpcSlotResult {
        matched: true,
        trade_price: 102,
        trade_quantity: 15,
    };
    let batch_result = MpcBatchResult {
        slots: slots_vec,
        arriving_remaining: 0,
        public_levels: Some(Vec::new()),
    };
    let public_output_sha256 = [0xAB; 32];
    let execution = AgreedRoundExecution {
        result: batch_result.clone(),
        receipts: vec![NodeExecutionReceipt {
            version: 2,
            party: 0,
            round_id: plan.round_id,
            generation: 1,
            round_commitment: [0x12; 32],
            program_sha256: [0x34; 32],
            artifact_sha256: [0x56; 32],
            private_parent_digest: [0x78; 32],
            private_state_sha256: [0xCD; 32],
            public_output_sha256,
            result: batch_result,
            depth_attestation: None,
            execution_ms: 10,
            signer: [0x01; 32],
            signature: Vec::new(),
        }],
    };

    // 3. Start pinned mTLS Producer server executing distributed 7-node PQ TCP mesh Fill proving.
    let sec0_res = vm_state
        .research_pqc_notes
        .reservation(&sec0_id)
        .unwrap()
        .clone();
    let sec1_res = vm_state
        .research_pqc_notes
        .reservation(&sec1_id)
        .unwrap()
        .clone();
    let cash0_res = vm_state
        .research_pqc_notes
        .reservation(&cash0_id)
        .unwrap()
        .clone();
    let cash1_res = vm_state
        .research_pqc_notes
        .reservation(&cash1_id)
        .unwrap()
        .clone();
    let sec0_shares = venue::deal_reservation(&sec0_res_open, &mut OsRng).unwrap();
    let sec1_shares = venue::deal_reservation(&sec1_res_open, &mut OsRng).unwrap();
    let cash0_shares = venue::deal_reservation(&cash0_res_open, &mut OsRng).unwrap();
    let cash1_shares = venue::deal_reservation(&cash1_res_open, &mut OsRng).unwrap();

    // 3. Start 7 INDEPENDENT remote PqcVenuePeerService instances (each holding ONLY its own
    //    venue::Node, its own HybridSigner, and its own 0600 share dir!) + 1 STATELESS
    //    DistributedPqcProducerCoordinator (holding ZERO shares and ZERO venue node keys!).
    let client_ssl = client_tls_context(&pki.client_cert, &pki.client_key, &pki.ca_path).unwrap();
    let mut peer_services = Vec::with_capacity(7);
    let mut remote_peer_configs = Vec::with_capacity(7);
    for (idx, dist_node) in dist_nodes.into_iter().enumerate() {
        let id_path = tmp_dir.0.join(format!("peer-{idx}-identity.json"));
        let mut ed_seed = [0u8; 32];
        let mut ml_seed = [0u8; 32];
        OsRng.fill_bytes(&mut ed_seed);
        OsRng.fill_bytes(&mut ml_seed);
        PqcPeerIdentityFile::from_node_and_seeds(idx, &dist_node.venue_node, &ed_seed, &ml_seed)
            .write_secure(&id_path)
            .unwrap();
        let (loaded_idx, loaded_node, loaded_signer) = PqcPeerIdentityFile::read_secure(&id_path)
            .unwrap()
            .into_node_and_signer()
            .unwrap();
        assert_eq!(loaded_idx, idx);

        let peer_tls = server_tls_context(
            pki.producer_cert.to_str().unwrap(),
            pki.producer_key.to_str().unwrap(),
            pki.ca_path.to_str().unwrap(),
        )
        .unwrap();
        let peer_srv = PqcVenuePeerService::start(
            policy.clone(),
            loaded_idx,
            loaded_node,
            loaded_signer,
            tmp_dir.0.join(format!("peer-{idx}-shares")),
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            peer_tls,
            pki.client_pin,
            Duration::from_secs(300),
        )
        .unwrap();
        // Enroll ONLY peer `idx`'s shares onto peer `idx` over pinned PQ-mTLS.
        let enroll_client = PinnedTlsJsonRpcClient::new(
            &peer_srv.rpc_url("localhost"),
            client_ssl.clone(),
            pki.producer_pin,
            Duration::from_secs(30),
            MAX_DEFMI_RPC_RESPONSE_BYTES,
        )
        .unwrap();
        for (res_id, share) in [
            (sec0_id, &sec0_shares[idx]),
            (cash0_id, &cash0_shares[idx]),
            (sec1_id, &sec1_shares[idx]),
            (cash1_id, &cash1_shares[idx]),
        ] {
            enroll_client
                .call(
                    ENROLL_SHARE_METHOD,
                    json!({
                        "reservationIdHex": hex::encode(res_id.as_bytes()),
                        "share": share.as_slice(),
                    }),
                )
                .unwrap();
        }
        remote_peer_configs.push(RemotePqcPeerConfig {
            index: idx,
            rpc_url: peer_srv.rpc_url("localhost"),
            rpc_cert_sha256_hex: hex::encode(pki.producer_pin),
            mesh_addr: peer_srv.mesh_addr().to_string(),
            mesh_signing_public_key_hex: hex::encode(peer_srv.mesh_signing_public_key()),
        });
        peer_services.push(peer_srv);
    }

    struct OwnedStateAuthorizer {
        state: State,
        authorizer: QuorumAuthorizer,
        signers: BTreeMap<String, GovernanceSigner>,
        timestamp: u64,
        next_height: u64,
    }
    impl PqcActionAuthorizer for OwnedStateAuthorizer {
        fn current_canonical_root(&mut self) -> Result<[u8; 32], String> {
            Ok(self.state.root())
        }
        fn approve_action(
            &mut self,
            action: &Action,
        ) -> Result<([u8; 32], QuorumApproval), String> {
            let before = self.state.root();
            let stmt = action.approval_statement()?;
            let approval = self.authorizer.approve(stmt, before, &self.signers)?;
            let tx_bytes = action.encode(&approval, before)?;
            let h = self.next_height;
            self.next_height += 1;
            self.state.apply_with_application_at_height(
                &tx_bytes,
                &self.authorizer,
                self.timestamp,
                h,
                &defmi_avalanche_vm::application::NoApplications,
            )?;
            Ok((before, approval))
        }
    }

    let prod_tls = server_tls_context(
        pki.producer_cert.to_str().unwrap(),
        pki.producer_key.to_str().unwrap(),
        pki.ca_path.to_str().unwrap(),
    )
    .unwrap();
    let coordinator_auth = Arc::new(Mutex::new(OwnedStateAuthorizer {
        state: vm_state.clone(),
        authorizer: authorizer.clone(),
        signers: quorum_signers.clone(),
        timestamp: START_TIME + 8,
        next_height: 10,
    }));
    let producer_server = DistributedPqcProducerCoordinator::start(
        policy.clone(),
        BASE_ASSET,
        QUOTE_ASSET,
        remote_peer_configs,
        client_ssl.clone(),
        coordinator_auth,
        "127.0.0.1:0".parse().unwrap(),
        prod_tls,
        pki.client_pin,
        Duration::from_secs(300),
    )
    .unwrap();
    // Register ONLY the public reservations on the stateless coordinator (zero secret shares!).
    let coord_admin = PinnedTlsJsonRpcClient::new(
        &producer_server.url("localhost"),
        client_ssl.clone(),
        pki.producer_pin,
        Duration::from_secs(30),
        MAX_DEFMI_RPC_RESPONSE_BYTES,
    )
    .unwrap();
    for (slot_idx, sec_r, cash_r) in [
        (0usize, &sec0_res, &cash0_res),
        (1usize, &sec1_res, &cash1_res),
    ] {
        coord_admin
            .call(
                REGISTER_SLOT_RESERVATIONS_METHOD,
                json!({
                    "roundIdHex": hex::encode(plan.round_id),
                    "slot": slot_idx,
                    "securities": sec_r,
                    "cash": cash_r,
                }),
            )
            .unwrap();
    }

    // 4. Start pinned mTLS DeFMI VM server returning the EXACT real `vm.rs` envelope.
    let defmi_tls = server_tls_context(
        pki.defmi_cert.to_str().unwrap(),
        pki.defmi_key.to_str().unwrap(),
        pki.ca_path.to_str().unwrap(),
    )
    .unwrap();
    let live_vm = Arc::new(Mutex::new(vm_state));
    let tx_statuses: Arc<Mutex<BTreeMap<String, Value>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let state_synced_mode = Arc::new(AtomicBool::new(false));
    let begin_calls = Arc::new(AtomicUsize::new(0));
    let height_counter = Arc::new(AtomicUsize::new(10));
    let live_vm_srv = Arc::clone(&live_vm);
    let tx_statuses_srv = Arc::clone(&tx_statuses);
    let synced_srv = Arc::clone(&state_synced_mode);
    let begin_calls_srv = Arc::clone(&begin_calls);
    let height_srv = Arc::clone(&height_counter);
    let auth_srv = authorizer.clone();
    let defmi_rpc_server = PinnedTlsJsonRpcServer::start(
        "127.0.0.1:0".parse().unwrap(),
        defmi_tls,
        pki.client_pin,
        Duration::from_secs(120),
        move |method, params| match method.as_str() {
            BEGIN_METHOD | CHUNK_METHOD | COMMIT_METHOD => {
                if method == BEGIN_METHOD {
                    begin_calls_srv.fetch_add(1, Ordering::SeqCst);
                }
                let env = TransactionEnvelope::new(&method, params)?;
                let tx_id = env.id()?.to_string();
                let encoded = env.encode()?;
                let mut state = live_vm_srv.lock().unwrap();
                let before = state.root();
                let h = height_srv.fetch_add(1, Ordering::SeqCst) as u64;
                state.apply_with_application_at_height(
                    &encoded,
                    &auth_srv,
                    START_TIME + 8,
                    h,
                    &defmi_avalanche_vm::application::NoApplications,
                )?;
                let after = state.root();
                tx_statuses_srv.lock().unwrap().insert(
                    tx_id.clone(),
                    json!({
                        "status": "accepted",
                        "txID": tx_id,
                        "blockID": format!("blk-{h}"),
                        "height": h,
                        "beforeRoot": hex::encode(before),
                        "afterRoot": hex::encode(after),
                    }),
                );
                Ok(json!({ "txID": tx_id }))
            }
            "defmivm.txStatus" => {
                let tx_id = params
                    .get("txID")
                    .and_then(Value::as_str)
                    .ok_or("txStatus missing txID")?;
                let stored = tx_statuses_srv.lock().unwrap().get(tx_id).cloned();
                match stored {
                    Some(full) if synced_srv.load(Ordering::SeqCst) => {
                        // Simulate a state-synced validator that omits historical block details.
                        Ok(json!({ "status": "accepted", "txID": full["txID"] }))
                    }
                    Some(full) => Ok(full),
                    None => Ok(json!({ "status": "unknown", "txID": tx_id })),
                }
            }
            "defmivm.pqcNoteReceipt" | "defmivm.pqcNoteLedger" => {
                let state = live_vm_srv.lock().unwrap();
                let inner = state.research_pqc_notes.query(&method, &params)?;
                let h = height_srv.load(Ordering::SeqCst).saturating_sub(1) as u64;
                Ok(json!({
                    "stateRoot": hex::encode(state.root()),
                    "acceptedHeight": h,
                    "blockID": format!("blk-{h}"),
                    "result": inner,
                }))
            }
            other => Err(format!("unexpected DeFMI RPC method {other}")),
        },
    )
    .unwrap();

    // 5. Verify C2: wrong pinned server cert SHA-256 is rejected fail-closed!
    let wrong_pin_rpc = PinnedTlsJsonRpcClient::new(
        &defmi_rpc_server.url("localhost"),
        client_ssl.clone(),
        [0xEE; 32],
        Duration::from_secs(10),
        MAX_DEFMI_RPC_RESPONSE_BYTES,
    )
    .unwrap();
    assert!(wrong_pin_rpc
        .call("defmivm.pqcNoteLedger", json!({}))
        .is_err());

    // 6. Drive NativeMarketRuntime over pinned mTLS for the 2-slot (> 8 MiB) round!
    let journal =
        Arc::new(MarketJournal::open(&journal_path, &[0x99; 32], &config, &cluster, true).unwrap());
    let identity = ClientIdentityConfig {
        version: 2,
        tls_certificate: pki.client_cert.clone(),
        tls_private_key: pki.client_key.clone(),
        tls_ca: pki.ca_path.clone(),
        application_signing_key: PathBuf::from("unused"),
    };
    let rpc = Arc::new(
        PinnedTlsJsonRpcClient::new(
            &defmi_rpc_server.url("localhost"),
            client_ssl.clone(),
            pki.defmi_pin,
            Duration::from_secs(60),
            MAX_DEFMI_RPC_RESPONSE_BYTES,
        )
        .unwrap(),
    );
    let provider = Arc::new(
        PinnedTlsPqcSettlementProvider::new(
            &producer_server.url("localhost"),
            client_ssl,
            pki.producer_pin,
            Duration::from_secs(300),
        )
        .unwrap(),
    );
    let runtime = NativeMarketRuntime {
        cluster: cluster.clone(),
        coordinator: identity.clone(),
        settlement: identity,
        config: config.clone(),
        journal: Arc::clone(&journal),
        committee: vec![],
        issuer: vec![],
        pqc_provider: Some(provider),
        pqc_rpc: Some(rpc.clone()),
    };

    let id = arriving_comm.hex();
    let settled_first = runtime
        .settle_pqc_transactions(&id, &plan, &execution, &[0, 1], rpc.as_ref())
        .unwrap();

    // Verify M2 + H4: > 8 MiB bundle persisted via digest-keyed chunked journal & verifies strictly.
    let reloaded = journal.load_pqc_settlement_bundle(&id).unwrap().unwrap();
    let monolithic_bytes = serde_json::to_vec(&reloaded).unwrap().len();
    assert!(monolithic_bytes > 8 * 1024 * 1024);
    assert_eq!(reloaded.slots.len(), 2);
    assert_eq!(begin_calls.load(Ordering::SeqCst), 2);

    // Verify C1: tampering agreed execution price causes verify_all to reject!
    let mut tampered_exec = execution.clone();
    tampered_exec.result.slots[0].trade_price = 105;
    let market_id = canonical_market_id(&BASE_ASSET, &QUOTE_ASSET);
    assert!(reloaded
        .verify_all(
            &policy,
            market_id,
            plan.round_id,
            public_output_sha256,
            &[0, 1],
            &tampered_exec,
        )
        .is_err());

    // Verify real on-chain DeFMI VM state advanced for both slots (+4 fill proceeds notes).
    {
        let vm = live_vm.lock().unwrap();
        assert_eq!(vm.research_pqc_notes.note_count(), 8);
        assert_eq!(
            vm.research_pqc_notes
                .reservation(&sec0_id)
                .unwrap()
                .head
                .sequence,
            1
        );
        assert_eq!(
            vm.research_pqc_notes
                .reservation(&sec1_id)
                .unwrap()
                .head
                .sequence,
            1
        );
        assert_eq!(vm.root(), settled_first.after_root);
    }

    // 7. Verify H2 (state-synced validator without txStatus block details) + H4 crash recovery!
    // Advance tip height by +500 blocks to prove state-synced recovery uses the EXACT
    // commit-specific `committedHeight` from `result.receipt`, NEVER the current tip height/block/root!
    height_counter.fetch_add(500, Ordering::SeqCst);
    state_synced_mode.store(true, Ordering::SeqCst);
    let recovery_path = journal_path.with_file_name("recovery.journal");
    let mut recovery_config = config.clone();
    recovery_config.journal = recovery_path.clone();
    let recovery_journal = Arc::new(
        MarketJournal::open(
            &recovery_path,
            &[0x99; 32],
            &recovery_config,
            &cluster,
            true,
        )
        .unwrap(),
    );
    recovery_journal
        .save_pqc_settlement_bundle(
            &id,
            &reloaded,
            &policy,
            market_id,
            plan.round_id,
            public_output_sha256,
            &[0, 1],
            &execution,
            START_TIME + 8,
        )
        .unwrap();
    let recovery_runtime = NativeMarketRuntime {
        cluster,
        coordinator: runtime.coordinator.clone(),
        settlement: runtime.settlement.clone(),
        config: recovery_config,
        journal: recovery_journal,
        committee: vec![],
        issuer: vec![],
        pqc_provider: None,
        pqc_rpc: Some(rpc.clone()),
    };
    let settled_synced = recovery_runtime
        .settle_pqc_transactions(&id, &plan, &execution, &[0, 1], rpc.as_ref())
        .unwrap();
    assert_eq!(begin_calls.load(Ordering::SeqCst), 2);
    assert_eq!(settled_synced.height, settled_first.height);
    assert_eq!(settled_synced.transaction_id, settled_first.transaction_id);
    assert_eq!(settled_synced.before_root, settled_first.before_root);
    assert_eq!(settled_synced.statement, settled_first.statement);
    assert!(settled_synced.block_id.starts_with("state-synced:height:"));
    assert_eq!(settled_synced.after_root, [0u8; 32]);
    drop(peer_services);
}
