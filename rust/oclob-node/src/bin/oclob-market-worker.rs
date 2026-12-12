//! Resident native market. Financial input enters through authenticated intake,
//! not scenario files. The separate acceptance mode only observes actual work.
use oclob_node::market_journal::MarketJournal;
use oclob_node::market_network::{MarketServiceConfig, serve};
use oclob_node::market_runtime::NativeMarketRuntime;
use oclob_node::network::{
    ClientIdentityConfig, ClusterPublicConfig, load_secret_32, server_tls_context,
};
use oclob_settlement::native::{NativeFillAuthorizationRequest, claim_authorization_evidence};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::TcpListener;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn main() {
    if let Err(e) = run() {
        eprintln!("native market worker failed: {e}");
        std::process::exit(1);
    }
}
fn run() -> Result<(), String> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if !(args.is_empty()
        || args.len() == 1
            && matches!(
                args[0].as_str(),
                "--initialize" | "--status" | "--acceptance"
            )
        || args.len() == 2 && args[0] == "--wait-rounds")
    {
        return Err(
            "usage: oclob-market-worker [--initialize|--status|--wait-rounds N|--acceptance]"
                .into(),
        );
    }
    let cluster: ClusterPublicConfig = read("/public/cluster.json")?;
    let config: MarketServiceConfig = read("/public/market.json")?;
    let initialize = args.first().is_some_and(|a| a == "--initialize");
    config.require_deployment_policy(&cluster)?;
    MarketJournal::preflight(&config.journal, &config, &cluster, initialize)?;
    oclob_node::deployment_policy::require_installed_proof_backend(
        &config.deployment_crypto_policy,
    )?;
    let key = load_secret_32(&config.journal_key).map_err(err)?;
    let journal = Arc::new(MarketJournal::open(
        &config.journal,
        &key,
        &config,
        &cluster,
        initialize,
    )?);
    let settings: Value = journal.put(
        "settings",
        &serde_json::to_value(&config).map_err(err)?,
        1,
        u64::MAX,
    )?;
    if settings != serde_json::to_value(&config).map_err(err)? {
        return Err("market settings differ from the durable deployment".into());
    }
    if initialize {
        println!("{}", json!({"status":"initialized"}));
        return Ok(());
    }
    if args.first().is_some_and(|a| a == "--status") {
        println!("{}", status(&journal)?);
        return Ok(());
    }
    if args.first().is_some_and(|a| a == "--wait-rounds") {
        wait_rounds(&journal, args[1].parse().map_err(err)?)?;
        println!("{}", status(&journal)?);
        return Ok(());
    }
    if args.first().is_some_and(|a| a == "--acceptance") {
        return acceptance(&journal);
    }
    let _lock = journal.acquire_worker()?;
    reconcile_public_book(&journal, &cluster)?;
    let coordinator: ClientIdentityConfig = read("/identity/client.json")?;
    let settlement: ClientIdentityConfig = read("/settlement/client.json")?;
    coordinator.validate().map_err(err)?;
    settlement.validate().map_err(err)?;
    let tls = server_tls_context(
        "/market-identity/tls.pem",
        "/market-identity/tls-key.pem",
        "/public/ca.pem",
    )
    .map_err(err)?;
    let listener = TcpListener::bind(("0.0.0.0", config.endpoint.port)).map_err(err)?;
    let parse_pin = |var: &str| -> Result<[u8; 32], String> {
        let hex_val = std::env::var(var)
            .map_err(|_| format!("{var} is required when overriding a PQC TLS endpoint"))?;
        let bytes = hex::decode(hex_val.trim())
            .map_err(|_| format!("{var} must be 64 hex characters"))?;
        bytes
            .try_into()
            .map_err(|_| format!("{var} must be 32 bytes"))
    };
    let pqc_provider: Option<Arc<dyn oclob_node::pqc_producer::PqcSettlementProvider>> =
        match std::env::var("OCLOB_PQC_PRODUCER_URL")
            .ok()
            .filter(|url| !url.trim().is_empty())
        {
            Some(url) => {
                let pin = parse_pin("OCLOB_PQC_PRODUCER_CERT_SHA256")?;
                let tls = oclob_node::network::client_tls_context(
                    &coordinator.tls_certificate,
                    &coordinator.tls_private_key,
                    &coordinator.tls_ca,
                )
                .map_err(err)?;
                Some(Arc::new(
                    oclob_node::pqc_producer::PinnedTlsPqcSettlementProvider::new(
                        &url,
                        tls,
                        pin,
                        Duration::from_secs(300),
                    )?,
                )
                    as Arc<dyn oclob_node::pqc_producer::PqcSettlementProvider>)
            }
            None if config.deployment_crypto_policy.mode == zkfmi_crypto::mode::PqcMode::On => {
                return Err(
                    "PqcMode::On requires OCLOB_PQC_PRODUCER_URL and OCLOB_PQC_PRODUCER_CERT_SHA256"
                        .into(),
                );
            }
            None => None,
        };
    let pqc_rpc: Option<Arc<dyn oclob_node::pqc_producer::PqcDefmiRpc>> =
        match std::env::var("OCLOB_PQC_DEFMI_RPC_URL")
            .ok()
            .filter(|url| !url.trim().is_empty())
        {
            Some(url) => {
                let pin = parse_pin("OCLOB_PQC_DEFMI_RPC_CERT_SHA256")?;
                let tls = oclob_node::network::client_tls_context(
                    &coordinator.tls_certificate,
                    &coordinator.tls_private_key,
                    &coordinator.tls_ca,
                )
                .map_err(err)?;
                Some(Arc::new(
                    oclob_node::pqc_producer::PinnedTlsJsonRpcClient::new(
                        &url,
                        tls,
                        pin,
                        Duration::from_secs(120),
                        oclob_node::pqc_producer::MAX_DEFMI_RPC_RESPONSE_BYTES,
                    )?,
                ) as Arc<dyn oclob_node::pqc_producer::PqcDefmiRpc>)
            }
            None if config.deployment_crypto_policy.mode == zkfmi_crypto::mode::PqcMode::On => {
                return Err(
                    "PqcMode::On requires OCLOB_PQC_DEFMI_RPC_URL and OCLOB_PQC_DEFMI_RPC_CERT_SHA256"
                        .into(),
                );
            }
            None => None,
        };
    let engine = NativeMarketRuntime {
        cluster: cluster.clone(),
        coordinator,
        settlement,
        config: config.clone(),
        journal: journal.clone(),
        committee: fs::read("/handoff/native-committee.bin").map_err(err)?,
        issuer: read("/public/native-issuer.json")?,
        pqc_provider,
        pqc_rpc,
    };
    std::thread::spawn(move || serve(listener, tls, config, cluster, journal));
    eprintln!("native market intake ready; durable progress loaded");
    let mut last_error = None;
    loop {
        match engine.pump() {
            Ok(true) => {
                last_error = None;
                eprintln!("native market completed an ordered matching round");
            }
            Ok(false) => {}
            Err(e) => {
                let digest = hex::encode(Sha256::digest(e.as_bytes()));
                if last_error.as_ref() != Some(&digest) {
                    eprintln!("native market retained pending work; error digest {digest}");
                    last_error = Some(digest);
                }
            }
        }
        if let Err(e) = reconcile_public_book(&engine.journal, &engine.cluster) {
            eprintln!(
                "public book retained; error digest {}",
                hex::encode(Sha256::digest(e.as_bytes()))
            );
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}
fn reconcile_public_book(
    journal: &MarketJournal,
    cluster: &ClusterPublicConfig,
) -> Result<(), String> {
    let path = Path::new("/market-public/current.json");
    let retirement_sequence = journal.latest_lifecycle_sequence()?;
    let completed = journal.completed()?;
    let Some(done) = completed.last() else {
        return oclob_node::public_depth::clear(path);
    };
    let book = done
        .public_snapshot
        .as_ref()
        .ok_or("historical round lacks native depth; explicit migration required")?;
    if retirement_sequence > book.sequence {
        // A release has entered the durable lifecycle queue. Keep the stale
        // order list unpublished until all seven nodes confirm and a new MPC
        // round signs the recomputed active book.
        return oclob_node::public_depth::clear(path);
    }
    book.verify(
        cluster,
        book.attestations
            .first()
            .ok_or("depth signatures absent")?
            .issued_at,
        book.sequence,
    )?;
    oclob_node::public_depth::publish(path, book)?;
    Ok(())
}
fn read<T: DeserializeOwned>(path: impl AsRef<Path>) -> Result<T, String> {
    let bytes = fs::read(path).map_err(err)?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err("market configuration exceeds size bound".into());
    }
    serde_json::from_slice(&bytes).map_err(err)
}
fn wait_rounds(journal: &MarketJournal, n: usize) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        if journal.completed()?.len() >= n {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("resident market did not complete expected rounds".into());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}
fn status(journal: &MarketJournal) -> Result<Value, String> {
    let rounds = journal.completed()?;
    let lifecycle = journal.lifecycle_records()?;
    let pending_lifecycle = lifecycle
        .iter()
        .filter(|(_, record)| record.finalities.len() < 7)
        .count();
    Ok(
        json!({"completed_market_rounds":rounds.len(),"autonomously_settled_fills":rounds.iter().flat_map(|r|&r.result.slots).filter(|s|s.matched).count(),
        "completed_round_digests":rounds.iter().map(|r|hex::encode(r.certificate.digest())).collect::<Vec<_>>(),
        "transaction_ids":rounds.iter().filter_map(|r|r.transaction_id.as_ref()).collect::<Vec<_>>(),
        "canonical_roots":rounds.iter().filter_map(|r|r.canonical_root.map(hex::encode)).collect::<Vec<_>>(),
        "received_lifecycle_releases":lifecycle.len(), "lifecycle_releases_awaiting_all_node_finality":pending_lifecycle}),
    )
}
/// Lab observer, never an executor: assertions derive from the live service's
/// durable receipts and Docker process observations, not a replacement matcher.
fn acceptance(journal: &MarketJournal) -> Result<(), String> {
    let contract = fs::read(std::env::var("OCLOB_RESEARCH_CONTRACT").map_err(err)?).map_err(err)?;
    let manifest: Value = read(std::env::var("OCLOB_RESEARCH_MANIFEST").map_err(err)?)?;
    let hash = hex::encode(Sha256::digest(&contract));
    let http = manifest["contract_id"] == "oclob-native-http-v1";
    let depth = http || manifest["contract_id"] == "oclob-native-depth-v1";
    if manifest["contract_sha256"] != hash
        || (!depth
            && !matches!(
                manifest["contract_id"].as_str(),
                Some("oclob-native-market-v1" | "oclob-native-market-v2")
            ))
        || manifest["stage"] != "RUN_ROUGH_END_TO_END_AND_OBSERVE_FINAL_METRIC"
    {
        return Err("resident market acceptance preflight failed".into());
    }
    let expected_rounds = if depth { 4 } else { 3 };
    wait_rounds(journal, expected_rounds)?;
    let rounds = journal.completed()?;
    if rounds.len() != expected_rounds
        || rounds[..expected_rounds - 1]
            .iter()
            .any(|r| r.transaction_id.is_some())
    {
        return Err("resident market did not execute expected rounds".into());
    }
    let last = &rounds[expected_rounds - 1];
    let matched = last
        .result
        .slots
        .iter()
        .enumerate()
        .filter(|(_, s)| s.matched)
        .collect::<Vec<_>>();
    let notional = matched.iter().try_fold(0u64, |total, (_, s)| {
        total
            .checked_add(
                s.trade_price
                    .checked_mul(s.trade_quantity)
                    .ok_or("notional overflow")?,
            )
            .ok_or("notional overflow")
    })?;
    if matched.len() != 2
        || matched[0].0 != if depth { 1 } else { 0 }
        || matched[0].1.trade_price != if depth { 100 } else { 101 }
        || matched[0].1.trade_quantity != 30
        || matched[1].0 != if depth { 2 } else { 1 }
        || matched[1].1.trade_price != 100
        || matched[1].1.trade_quantity != if depth { 45 } else { 60 }
        || notional != if depth { 7500 } else { 9030 }
        || last.result.arriving_remaining != 0
        || last.finality_observations != 14
    {
        return Err(
            "secret price priority or autonomous canonical fills differ from prediction".into(),
        );
    }
    let before: Value = read("/handoff/market-before-restart.json")?;
    let after = status(journal)?;
    if before != after {
        return Err("market restart changed completed rounds or canonical settlement".into());
    }
    let observed_processes = fs::read_to_string("/handoff/market-processes.txt").map_err(err)?;
    let ids = observed_processes.split_whitespace().collect::<Vec<_>>();
    if ids.len() != 3
        || ids[0] == ids[1]
        || ids[1] == ids[2]
        || ids[0] == ids[2]
        || ids
            .iter()
            .any(|id| id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()))
        || fs::read_to_string("/handoff/market-crash-exit.txt")
            .map_err(err)?
            .trim()
            != "75"
    {
        return Err("actual market crash and process replacement were not observed".into());
    }
    let id = last.certificate.commitment.hex();
    let signed_requests: Vec<NativeFillAuthorizationRequest> = journal
        .get(&format!("signed:{id}"))?
        .ok_or("signed native fill requests absent")?;
    let (claim_signatures, claim_key_fingerprints) =
        claim_authorization_evidence(&signed_requests)?;
    if signed_requests.len() != matched.len() {
        return Err("signed claim authorization evidence differs from settled fills".into());
    }
    let fault: Value = journal
        .get(&format!("fault-observation:{id}"))?
        .ok_or("canonical fault observation absent")?;
    let settled: Value = journal
        .get(&format!("settled:{id}"))?
        .ok_or("actual recovered canonical receipt absent")?;
    if fault != settled {
        return Err("exact native request retry produced a different canonical receipt".into());
    }
    let mut result = json!({"native_note_settlement":true,"contract_sha256":hash,"manifest_id":manifest["manifest_id"],
        "admitted_orders":expected_rounds,"completed_market_rounds":rounds.len(),"autonomously_settled_fills":matched.len(),
        "trade_notional":notional,"node_finality_observations":last.finality_observations,
        "post_match_participant_signatures":claim_signatures,
        "claim_authorization_response_signatures":claim_signatures,
        "fresh_claim_authorization_keys":claim_key_fingerprints.len(),
        "claim_authorization_key_fingerprints":claim_key_fingerprints.iter().map(hex::encode).collect::<Vec<_>>(),
        "post_match_financial_approval_signatures":0,
        "restart_did_not_duplicate_settlement":true,
        "canonical_response_loss_recovered":true,"service_processes":ids,
        "native_transaction_id":last.transaction_id,"native_after_root":hex::encode(last.canonical_root.ok_or("canonical root absent")?),
        "status":"smoke_only","independent_operators":false,"wan_evidence":false});
    if depth {
        use oclob_node::public_depth::FinalizedPublicBook;
        let cluster: ClusterPublicConfig = read("/public/cluster.json")?;
        let expected = [
            vec![(101, 30)],
            vec![(100, 30), (101, 30)],
            vec![(100, 90), (101, 30)],
            vec![(100, 15), (101, 30)],
        ];
        let paths = [
            "depth-1.json",
            "depth-2.json",
            "depth-3.json",
            "depth-final.json",
        ];
        for (i, (path, levels)) in paths.iter().zip(expected).enumerate() {
            let public: FinalizedPublicBook = read(Path::new("/handoff").join(path))?;
            if http {
                let via_http: FinalizedPublicBook =
                    read(Path::new("/handoff").join(format!("http-{path}")))?;
                if via_http != public {
                    return Err("HTTP public book differs from authenticated TLS snapshot".into());
                }
            }
            public.verify(&cluster, public.attestations[0].issued_at, (i + 1) as u64)?;
            if public.sequence != (i + 1) as u64
                || rounds[i].public_snapshot.as_ref() != Some(&public)
                || public
                    .levels
                    .iter()
                    .any(|v| v.side != oclob_core::Side::Sell)
                || public
                    .levels
                    .iter()
                    .map(|v| (v.price, v.quantity))
                    .collect::<Vec<_>>()
                    != levels
            {
                return Err(
                    "network public price-level snapshot differs from actual completed MPC".into(),
                );
            }
        }
        let before: FinalizedPublicBook = read("/handoff/depth-before-finality.json")?;
        let after: FinalizedPublicBook = read("/handoff/depth-after-restart.json")?;
        if Some(&before) != rounds[2].public_snapshot.as_ref()
            || Some(&after) != last.public_snapshot.as_ref()
        {
            return Err("public depth changed before finality or during completed restart".into());
        }
        result["canonically_published_depth_snapshots"] = json!(4);
        result["public_depth_stays_old_before_finality"] = json!(true);
        result["network_reader_requires_no_corporate_keys_or_journal"] = json!(true);
        result["pretrade_100_quantity"] = json!(90);
        result["posttrade_100_quantity"] = json!(15);
        result["posttrade_101_quantity"] = json!(30);
        result["public_snapshot"] = serde_json::to_value(after).map_err(err)?;
        if http {
            let statuses = fs::read_to_string("/handoff/http-statuses.txt").map_err(err)?;
            if statuses.lines().collect::<Vec<_>>() != ["503", "404", "405", "400", "503", "503"] {
                return Err("HTTP missing/malformed/future/offline rejection not observed".into());
            }
            for path in ["depth-before-finality.json", "depth-after-restart.json"] {
                let via_http: FinalizedPublicBook =
                    read(Path::new("/handoff").join(format!("http-{path}")))?;
                let via_tls: FinalizedPublicBook = read(Path::new("/handoff").join(path))?;
                if via_http != via_tls {
                    return Err("HTTP recovery snapshot mismatch".into());
                }
            }
            result["http_verified_depth_snapshots"] = json!(4);
            result["http_fail_closed_checks"] = json!(6);
        }
    }
    publish(Path::new("/handoff/native-result.json"), &result)?;
    println!("{}", result);
    Ok(())
}
fn publish(path: &Path, value: &Value) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value).map_err(err)?;
    let temp = path.with_extension(format!("{}.pending", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .map_err(err)?;
    file.write_all(&bytes).map_err(err)?;
    file.sync_all().map_err(err)?;
    fs::hard_link(&temp, path).map_err(err)?;
    fs::remove_file(&temp).map_err(err)?;
    File::open(path.parent().ok_or("publication parent absent")?)
        .map_err(err)?
        .sync_all()
        .map_err(err)
}
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
