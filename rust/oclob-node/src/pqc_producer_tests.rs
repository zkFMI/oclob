use super::*;
use crate::executor::NodeExecutionReceipt;
use crate::market_journal::MarketJournal;
use crate::market_network::{MarketEndpoint, MarketServiceConfig};
use crate::market_runtime::NativeMarketRuntime;
use crate::network::{ClientIdentityConfig, ClusterNodePublic, ClusterPublicConfig};
use defmi::facility::QuorumAuthorizer;
use defmi::governance::{GovernanceSigner, public_development_keys_for_policy};
use defmi::pqc_notes::proof::{self, Basis, Escrow, IssuanceTerms, Recipient, SpentNote, Window};
use defmi::pqc_notes::{NoteOpening, SpendingKey};
use defmi_avalanche_vm::research_pqc_notes::{BEGIN_METHOD, CHUNK_METHOD, COMMIT_METHOD};
use defmi_avalanche_vm::state::State;
use oclob_core::application_crypto::SigningKey;
use oclob_core::{MAX_MATCH_SLOTS, MpcBatchResult, MpcSlotResult, OrderCommitment};
use oclob_edge::{NodeDecryptionKey, NodeEncryptionKey};
use oclob_ordering::OrderingCommittee;
use rand_core::RngCore;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Response, Server};
use zkfmi_crypto::hybrid::kem::HybridKemKey;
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
        let _ = std::fs::remove_dir_all(&self.0);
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

struct StateChainingAuthorizer<'a> {
    state: State,
    authorizer: &'a QuorumAuthorizer,
    signers: &'a BTreeMap<String, GovernanceSigner>,
    timestamp: u64,
}

impl PqcActionAuthorizer for StateChainingAuthorizer<'_> {
    fn current_canonical_root(&mut self) -> Result<[u8; 32], String> {
        Ok(self.state.root())
    }

    fn approve_action(&mut self, action: &Action) -> Result<([u8; 32], QuorumApproval), String> {
        let before = self.state.root();
        let stmt = action.approval_statement()?;
        let approval = self.authorizer.approve(stmt, before, self.signers)?;
        let tx_bytes = action.encode(&approval, before)?;
        self.state.apply(&tx_bytes, self.authorizer, self.timestamp)?;
        Ok((before, approval))
    }
}

fn dummy_cluster(
    policy: &DeploymentCryptoPolicy,
) -> (ClusterPublicConfig, MarketServiceConfig, PathBuf, TempDir) {
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "oclob-pqc-prod-{}-{suffix}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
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

struct LiveRpcHandle {
    url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for LiveRpcHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn spawn_json_rpc_server(
    handler: impl Fn(String, Value) -> Result<Value, String> + Send + 'static,
) -> LiveRpcHandle {
    let server = Server::http("127.0.0.1:0").unwrap();
    let addr = server.server_addr().to_ip().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !thread_stop.load(Ordering::SeqCst) {
            let Ok(Some(mut req)) = server.recv_timeout(Duration::from_millis(50)) else {
                continue;
            };
            let mut body = Vec::new();
            let _ = req.as_reader().read_to_end(&mut body);
            let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let id = parsed.get("id").cloned().unwrap_or(json!(1));
            let method = parsed
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let params = parsed.get("params").cloned().unwrap_or(json!({}));
            let payload = match handler(method, params) {
                Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
                Err(error) => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": error } }),
            };
            let bytes = serde_json::to_vec(&payload).unwrap();
            let resp = Response::from_data(bytes).with_header(
                Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap(),
            );
            let _ = req.respond(resp);
        }
    });
    LiveRpcHandle {
        url: format!("http://{addr}/rpc"),
        stop,
        handle: Some(handle),
    }
}

/// Real multi-slot (2 fills, combined bundle > 8 MiB) end-to-end test over live TCP HTTP JSON-RPC:
///   1. Real DeFMI VM (`State`) issues & reserves 2 independent seller securities + 2 buyer cash reservations.
///   2. Real `HttpPqcSettlementProvider` server produces a 2-slot verified `PqcRoundSettlementBundle`
///      (single-circuit OCLOB VOLEith proofs + 7-node DeFMI Fill VOLEith proofs + quorum-signed payloads).
///   3. `NativeMarketRuntime::settle_pqc_transactions` automatically invokes `HttpPqcSettlementProvider`
///      over TCP, persists across bounded per-chunk/per-slot `MarketJournal` entries (proving > 8 MiB
///      multi-slot bundles fit cleanly under the 8 MiB outbox cap), submits every `Begin`/`Chunk`/`Commit`
///      over real TCP JSON-RPC (`HttpPqcDefmiRpc`) to the live DeFMI VM server, polls `defmivm.txStatus`,
///      and verifies `defmivm.pqcNoteReceipt` (`statementDigest` + `proofSha512`) for both slots.
///   4. Crash-recovery check: clears `settled:{id}` on a fresh journal with `pqc-settlement:{id}` intact,
///      re-runs `settle_pqc_transactions`, and confirms zero duplicate `Begin` submissions and identical
///      canonical `Settled` output.
#[test]
fn pqc_multislot_live_http_rpc_auto_producer_journal_and_crash_recovery_e2e() {
    let policy = test_policy();
    let all_signers = public_development_keys_for_policy(&policy).unwrap();
    let nodes_vk = all_signers
        .iter()
        .map(|(n, s)| (n.clone(), s.verifying_key()))
        .collect();
    let authorizer = QuorumAuthorizer::new_for_deployment(
        nodes_vk,
        3,
        1,
        &policy.deployment_id,
        policy.clone(),
    )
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
    let venue_nodes = venue::deal_nodes(&mut OsRng).unwrap();
    let venue_authority = venue::authority(&policy, &venue_nodes, &mut OsRng).unwrap();

    // 1. Issue securities to seller0 (100) & seller1 (80) and cash to buyer0 (8_000) & buyer1 (6_000).
    let issue_note = |state: &mut State, asset: [u8; 32], amount: u64, party: &TestParty, ts: u64| {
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

    // 2. Reserve all four notes on the real DeFMI VM.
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
    let (cash0_id, cash0_res_open) =
        reserve_note(&mut vm_state, &cash0_open, &buyer0, 2, 8_000, START_TIME + 6);
    let (cash1_id, cash1_res_open) =
        reserve_note(&mut vm_state, &cash1_open, &buyer1, 3, 6_000, START_TIME + 7);
    assert_eq!(vm_state.research_pqc_notes.note_count(), 4);
    assert_eq!(vm_state.research_pqc_notes.reservation_count(), 4);

    // 3. Build an agreed 2-slot OCLOB matching round (slot 0: 25 @ 104 = 2_600; slot 1: 15 @ 102 = 1_530).
    let (cluster, config, journal_path, _tmp) = dummy_cluster(&policy);
    let coordinator_key = SigningKey::from_bytes(&[0x55; 64]);
    let arriving_comm = OrderCommitment([0x77; 32]);
    let resting0 = OrderCommitment([0x66; 32]);
    let resting1 = OrderCommitment([0x67; 32]);
    let mut ordering = OrderingCommittee::deterministic_for_demo().unwrap();
    let cert = ordering
        .certify("SEC-CASH", arriving_comm, START_TIME + 3600, START_TIME + 8)
        .unwrap();
    let plan = RoundPlan::sign(
        cert,
        vec![resting0, resting1],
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

    // 4. Spawn live TCP HTTP JSON-RPC producer server (serving `oclob.producePqcSettlementBundle`).
    let sec0_res = vm_state.research_pqc_notes.reservation(&sec0_id).unwrap().clone();
    let sec1_res = vm_state.research_pqc_notes.reservation(&sec1_id).unwrap().clone();
    let cash0_res = vm_state.research_pqc_notes.reservation(&cash0_id).unwrap().clone();
    let cash1_res = vm_state.research_pqc_notes.reservation(&cash1_id).unwrap().clone();
    let sec0_shares = venue::deal_reservation(&sec0_res_open, &mut OsRng).unwrap();
    let sec1_shares = venue::deal_reservation(&sec1_res_open, &mut OsRng).unwrap();
    let cash0_shares = venue::deal_reservation(&cash0_res_open, &mut OsRng).unwrap();
    let cash1_shares = venue::deal_reservation(&cash1_res_open, &mut OsRng).unwrap();

    let producer_vm_snapshot = vm_state.clone();
    let producer_authorizer = authorizer.clone();
    let producer_signers = quorum_signers.clone();
    let producer_server = spawn_json_rpc_server(move |method, params| {
        if method != "oclob.producePqcSettlementBundle" {
            return Err(format!("unexpected producer method {method}"));
        }
        let req_policy: DeploymentCryptoPolicy =
            serde_json::from_value(params["policy"].clone()).map_err(|e| e.to_string())?;
        let req_plan: RoundPlan =
            serde_json::from_value(params["plan"].clone()).map_err(|e| e.to_string())?;
        let req_exec: AgreedRoundExecution =
            serde_json::from_value(params["execution"].clone()).map_err(|e| e.to_string())?;
        let req_slots: Vec<usize> =
            serde_json::from_value(params["slots"].clone()).map_err(|e| e.to_string())?;
        let mut chaining = StateChainingAuthorizer {
            state: producer_vm_snapshot.clone(),
            authorizer: &producer_authorizer,
            signers: &producer_signers,
            timestamp: START_TIME + 8,
        };
        let produced = produce_pqc_round_settlement_bundle(
            &req_policy,
            BASE_ASSET,
            QUOTE_ASSET,
            &req_plan,
            &req_exec,
            &req_slots,
            &venue_nodes,
            &[
                PqcMatchedSlotInput {
                    slot: 0,
                    securities_reservation: &sec0_res,
                    cash_reservation: &cash0_res,
                    securities_shares: &sec0_shares,
                    cash_shares: &cash0_shares,
                    buyer_initial_reserve_amount: 8_000,
                },
                PqcMatchedSlotInput {
                    slot: 1,
                    securities_reservation: &sec1_res,
                    cash_reservation: &cash1_res,
                    securities_shares: &sec1_shares,
                    cash_shares: &cash1_shares,
                    buyer_initial_reserve_amount: 6_000,
                },
            ],
            &mut chaining,
        )?;
        serde_json::to_value(produced.bundle).map_err(|e| e.to_string())
    });

    // 5. Spawn live TCP HTTP JSON-RPC DeFMI VM server (backed by real `State::apply`).
    let live_vm = Arc::new(Mutex::new(vm_state));
    let tx_statuses: Arc<Mutex<BTreeMap<String, Value>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let begin_calls = Arc::new(AtomicUsize::new(0));
    let height_counter = Arc::new(AtomicUsize::new(10));
    let live_vm_srv = Arc::clone(&live_vm);
    let tx_statuses_srv = Arc::clone(&tx_statuses);
    let begin_calls_srv = Arc::clone(&begin_calls);
    let height_srv = Arc::clone(&height_counter);
    let auth_srv = authorizer.clone();
    let defmi_rpc_server = spawn_json_rpc_server(move |method, params| match method.as_str() {
        BEGIN_METHOD | CHUNK_METHOD | COMMIT_METHOD => {
            if method == BEGIN_METHOD {
                begin_calls_srv.fetch_add(1, Ordering::SeqCst);
            }
            let env = TransactionEnvelope::new(&method, params)?;
            let tx_id = env.id()?.to_string();
            let encoded = env.encode()?;
            let mut state = live_vm_srv.lock().unwrap();
            let before = state.root();
            state.apply(&encoded, &auth_srv, START_TIME + 8)?;
            let after = state.root();
            let h = height_srv.fetch_add(1, Ordering::SeqCst) as u64;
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
            Ok(tx_statuses_srv
                .lock()
                .unwrap()
                .get(tx_id)
                .cloned()
                .unwrap_or_else(|| json!({ "status": "unknown", "txID": tx_id })))
        }
        "defmivm.pqcNoteReceipt" => {
            let state = live_vm_srv.lock().unwrap();
            state.research_pqc_notes.query("defmivm.pqcNoteReceipt", &params)
        }
        other => Err(format!("unexpected DeFMI RPC method {other}")),
    });

    // 6. Construct real `NativeMarketRuntime` with `HttpPqcSettlementProvider` + `HttpPqcDefmiRpc`
    //    (the exact production types wired into `oclob-market-worker`).
    let journal = Arc::new(
        MarketJournal::open(&journal_path, &[0x99; 32], &config, &cluster, true).unwrap(),
    );
    let identity = ClientIdentityConfig {
        version: 2,
        tls_certificate: "unused".into(),
        tls_private_key: "unused".into(),
        tls_ca: "unused".into(),
        application_signing_key: "unused".into(),
    };
    let rpc = Arc::new(HttpPqcDefmiRpc::new(
        defmi_rpc_server.url.clone(),
        Duration::from_secs(60),
    ));
    let runtime = NativeMarketRuntime {
        cluster: cluster.clone(),
        coordinator: identity.clone(),
        settlement: identity,
        config: config.clone(),
        journal: Arc::clone(&journal),
        committee: vec![],
        issuer: vec![],
        pqc_provider: Some(Arc::new(HttpPqcSettlementProvider::new(
            producer_server.url.clone(),
            Duration::from_secs(300),
        ))),
        pqc_rpc: Some(rpc.clone()),
    };

    let id = arriving_comm.hex();
    let settled_first = runtime
        .settle_pqc_transactions(&id, &plan, &execution, &[0, 1], rpc.as_ref())
        .unwrap();

    // Verify M2: combined 2-slot bundle JSON exceeds 8 MiB, yet per-slot/per-chunk journal storage succeeded!
    let reloaded = journal.load_pqc_settlement_bundle(&id).unwrap().unwrap();
    let monolithic_bytes = serde_json::to_vec(&reloaded).unwrap().len();
    assert!(
        monolithic_bytes > 8 * 1024 * 1024,
        "expected 2-slot bundle ({monolithic_bytes} bytes) to exceed 8 MiB monolithic outbox cap"
    );
    assert_eq!(reloaded.slots.len(), 2);
    assert_eq!(begin_calls.load(Ordering::SeqCst), 2);

    // Verify real on-chain DeFMI VM state advanced for BOTH matched slots (+4 fill proceeds notes).
    {
        let vm = live_vm.lock().unwrap();
        assert_eq!(vm.research_pqc_notes.note_count(), 8);
        assert_eq!(vm.research_pqc_notes.reservation(&sec0_id).unwrap().head.sequence, 1);
        assert_eq!(vm.research_pqc_notes.reservation(&sec1_id).unwrap().head.sequence, 1);
        assert_eq!(vm.research_pqc_notes.reservation(&cash0_id).unwrap().head.sequence, 1);
        assert_eq!(vm.research_pqc_notes.reservation(&cash1_id).unwrap().head.sequence, 1);
        assert_eq!(vm.root(), settled_first.after_root);
    }

    // 7. Crash-recovery idempotency: fresh journal containing `pqc-settlement:{id}` (no `settled:{id}`)
    //    must recover the identical `Settled` receipt without re-submitting `Begin` for either slot.
    let recovery_path = journal_path.with_file_name("recovery.journal");
    let mut recovery_config = config.clone();
    recovery_config.journal = recovery_path.clone();
    let recovery_journal = Arc::new(
        MarketJournal::open(&recovery_path, &[0x99; 32], &recovery_config, &cluster, true).unwrap(),
    );
    let market_id = canonical_market_id(&BASE_ASSET, &QUOTE_ASSET);
    recovery_journal
        .save_pqc_settlement_bundle(
            &id,
            &reloaded,
            &policy,
            market_id,
            plan.round_id,
            public_output_sha256,
            &[0, 1],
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
    let settled_recovered = recovery_runtime
        .settle_pqc_transactions(&id, &plan, &execution, &[0, 1], rpc.as_ref())
        .unwrap();
    assert_eq!(
        begin_calls.load(Ordering::SeqCst),
        2,
        "crash recovery must not re-submit already committed slots"
    );
    assert_eq!(settled_recovered, settled_first);
}
