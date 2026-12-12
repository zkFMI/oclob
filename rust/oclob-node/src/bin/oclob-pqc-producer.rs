//! Production pinned PQ-mTLS server binary for distributed 7-node OCLOB PQC settlement.
//!
//! Runs in one of two strictly separated operational modes (`OCLOB_PQC_PRODUCER_MODE`):
//! - `peer`: runs [`PqcVenuePeerService`] for ONE venue node holding ONLY its own
//!   `venue::Node`, its own `HybridSigner`, and its own local reservation share store.
//! - `coordinator`: runs [`DistributedPqcProducerCoordinator`] holding ZERO reservation
//!   shares and ZERO venue node keys, orchestrating 7 remote `peer` hosts over pinned
//!   PQ-mTLS + `PqMeshChannel` and serving `oclob.producePqcSettlementBundle`.

use defmi::facility::{QuorumApproval, QuorumAuthorizer};
use defmi::governance::GovernanceSigner;
use defmi_avalanche_vm::research_pqc_notes::Action;
use defmi_avalanche_vm::state::State;
use oclob_node::deployment_policy::require_installed_proof_backend;
use oclob_node::market_network::MarketServiceConfig;
use oclob_node::network::{ClusterPublicConfig, client_tls_context, server_tls_context};
use oclob_node::pqc_distributed_service::{
    DistributedPqcProducerCoordinator, PqcPeerIdentityFile, PqcVenuePeerService,
    RemotePqcPeerConfig,
};
use oclob_node::pqc_producer::PqcActionAuthorizer;
use serde::{Deserialize, de::DeserializeOwned};
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zkfmi_crypto::backend::{Ed25519Signer, MlDsa65Signer};
use zkfmi_crypto::hybrid::signature::HybridSigner;
use zkfmi_crypto::key::KeyRecord;
use zkfmi_crypto::mode::PqcMode;

fn read_json<T: DeserializeOwned>(path: impl AsRef<Path>) -> Result<T, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

fn parse_hex_32(value: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(value.trim()).map_err(|_| format!("{label} must be 64 hex chars"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be 32 bytes"))
}

fn required_env(name: &str) -> Result<String, String> {
    std::env::var(name)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| format!("{name} is required"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnrolledGovernanceSignerConfig {
    node_id: String,
    ed25519_seed_hex: String,
    mldsa65_seed_hex: String,
    record: KeyRecord,
}

/// On-disk quorum authorizer configuration for coordinator mode (`0600` protected).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CoordinatorAuthorizerConfig {
    base_asset_hex: String,
    quote_asset_hex: String,
    state_snapshot_path: PathBuf,
    committee_keys: BTreeMap<String, KeyRecord>,
    threshold: usize,
    epoch: u64,
    #[serde(default)]
    next_block_height: u64,
    signers: Vec<EnrolledGovernanceSignerConfig>,
}

struct LiveQuorumStateAuthorizer {
    state: State,
    authorizer: QuorumAuthorizer,
    signers: BTreeMap<String, GovernanceSigner>,
    next_block_height: u64,
}

impl LiveQuorumStateAuthorizer {
    fn load(
        path: &Path,
        policy: &zkfmi_crypto::mode::DeploymentCryptoPolicy,
    ) -> Result<(Self, [u8; 32], [u8; 32]), String> {
        let meta = fs::metadata(path).map_err(|e| e.to_string())?;
        if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "coordinator authorizer config {} must be a 0600 regular file",
                path.display()
            ));
        }
        let cfg: CoordinatorAuthorizerConfig = read_json(path)?;
        let base_asset = parse_hex_32(&cfg.base_asset_hex, "baseAssetHex")?;
        let quote_asset = parse_hex_32(&cfg.quote_asset_hex, "quoteAssetHex")?;
        let state_bytes = fs::read(&cfg.state_snapshot_path).map_err(|e| {
            format!(
                "failed to read DeFMI state snapshot {}: {e}",
                cfg.state_snapshot_path.display()
            )
        })?;
        let state = State::decode(&state_bytes)?;
        let authorizer = QuorumAuthorizer::new_for_deployment(
            cfg.committee_keys,
            cfg.threshold,
            cfg.epoch,
            &policy.deployment_id,
            policy.clone(),
        )?;
        let mut signers = BTreeMap::new();
        for entry in cfg.signers {
            let ed_seed = parse_hex_32(&entry.ed25519_seed_hex, "ed25519SeedHex")?;
            let ml_seed = parse_hex_32(&entry.mldsa65_seed_hex, "mldsa65SeedHex")?;
            let hybrid = HybridSigner::new(
                Ed25519Signer::from_seed(&ed_seed),
                MlDsa65Signer::from_seed(&ml_seed),
            );
            let signer = GovernanceSigner::new(hybrid, entry.record)?;
            signers.insert(entry.node_id, signer);
        }
        Ok((
            Self {
                state,
                authorizer,
                signers,
                next_block_height: cfg.next_block_height,
            },
            base_asset,
            quote_asset,
        ))
    }
}

impl PqcActionAuthorizer for LiveQuorumStateAuthorizer {
    fn current_canonical_root(&mut self) -> Result<[u8; 32], String> {
        Ok(self.state.root())
    }

    fn approve_action(&mut self, action: &Action) -> Result<([u8; 32], QuorumApproval), String> {
        let before = self.state.root();
        let stmt = action.approval_statement()?;
        let approval = self.authorizer.approve(stmt, before, &self.signers)?;
        let tx_bytes = action.encode(&approval, before)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        let h = self.next_block_height;
        if self.next_block_height > 0 {
            self.next_block_height += 1;
        }
        self.state.apply_with_application_at_height(
            &tx_bytes,
            &self.authorizer,
            now,
            h,
            &defmi_avalanche_vm::application::NoApplications,
        )?;
        Ok((before, approval))
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("oclob-pqc-producer failed: {e}");
        std::process::exit(1);
    }
}

fn resolve_producer_mode() -> Result<String, String> {
    let mut cli_mode: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--mode" {
            let value = args
                .next()
                .ok_or_else(|| "--mode requires a value ('peer' or 'coordinator')".to_owned())?;
            cli_mode = Some(value);
        } else if let Some(value) = arg.strip_prefix("--mode=") {
            cli_mode = Some(value.to_owned());
        } else {
            return Err(format!(
                "unsupported CLI argument '{arg}' (only --mode peer|coordinator is supported)"
            ));
        }
    }
    cli_mode
        .or_else(|| {
            std::env::var("OCLOB_PQC_PRODUCER_MODE")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .ok_or_else(|| {
            "explicit --mode <peer|coordinator> or OCLOB_PQC_PRODUCER_MODE is required".to_owned()
        })
}

fn run() -> Result<(), String> {
    let mode = resolve_producer_mode()?;
    let cluster: ClusterPublicConfig = read_json("/public/cluster.json")?;
    let config: MarketServiceConfig = read_json("/public/market.json")?;
    config.require_deployment_policy(&cluster)?;
    if config.deployment_crypto_policy.mode != PqcMode::On {
        return Err("oclob-pqc-producer requires PqcMode::On deployment policy".into());
    }
    require_installed_proof_backend(&config.deployment_crypto_policy)?;
    let bind_addr: SocketAddr = std::env::var("OCLOB_PQC_PRODUCER_BIND")
        .unwrap_or_else(|_| "0.0.0.0:18443".to_owned())
        .parse()
        .map_err(|e| format!("invalid OCLOB_PQC_PRODUCER_BIND: {e}"))?;
    let client_pin = parse_hex_32(
        &required_env("OCLOB_PQC_PRODUCER_CLIENT_CERT_SHA256")?,
        "OCLOB_PQC_PRODUCER_CLIENT_CERT_SHA256",
    )?;
    let tls_cert = std::env::var("OCLOB_PQC_PRODUCER_TLS_CERT")
        .unwrap_or_else(|_| "/pqc-producer-identity/tls.pem".to_owned());
    let tls_key = std::env::var("OCLOB_PQC_PRODUCER_TLS_KEY")
        .unwrap_or_else(|_| "/pqc-producer-identity/tls-key.pem".to_owned());
    let tls_ca = std::env::var("OCLOB_PQC_PRODUCER_TLS_CA")
        .unwrap_or_else(|_| "/public/ca.pem".to_owned());
    let server_tls = server_tls_context(&tls_cert, &tls_key, &tls_ca).map_err(|e| e.to_string())?;
    let expected_policy = config.deployment_crypto_policy.clone();

    match mode.as_str() {
        "peer" => {
            let identity_path = PathBuf::from(required_env("OCLOB_PQC_PEER_IDENTITY_PATH")?);
            let share_dir = PathBuf::from(required_env("OCLOB_PQC_PEER_SHARE_DIR")?);
            let mesh_bind: SocketAddr = required_env("OCLOB_PQC_PEER_MESH_BIND")?
                .parse()
                .map_err(|e| format!("invalid OCLOB_PQC_PEER_MESH_BIND: {e}"))?;
            let (node_index, venue_node, transport_signer) =
                PqcPeerIdentityFile::read_secure(&identity_path)?.into_node_and_signer()?;
            let service = PqcVenuePeerService::start(
                expected_policy,
                node_index,
                venue_node,
                transport_signer,
                share_dir,
                mesh_bind,
                bind_addr,
                server_tls,
                client_pin,
                Duration::from_secs(300),
            )?;
            eprintln!(
                "oclob-pqc-producer peer {node_index} ready: rpc={} mesh={}",
                service.rpc_address(),
                service.mesh_addr()
            );
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        "coordinator" => {
            let peers_path = PathBuf::from(required_env("OCLOB_PQC_PEERS_CONFIG_PATH")?);
            let auth_path = PathBuf::from(required_env("OCLOB_PQC_AUTHORIZER_CONFIG_PATH")?);
            let peer_configs: Vec<RemotePqcPeerConfig> = read_json(&peers_path)?;
            let (authorizer, base_asset, quote_asset) =
                LiveQuorumStateAuthorizer::load(&auth_path, &expected_policy)?;
            let peer_client_tls =
                client_tls_context(&tls_cert, &tls_key, &tls_ca).map_err(|e| e.to_string())?;
            let coordinator = DistributedPqcProducerCoordinator::start(
                expected_policy,
                base_asset,
                quote_asset,
                peer_configs,
                peer_client_tls,
                Arc::new(Mutex::new(authorizer)),
                bind_addr,
                server_tls,
                client_pin,
                Duration::from_secs(300),
            )?;
            eprintln!(
                "oclob-pqc-producer coordinator ready on {}",
                coordinator.address()
            );
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        other => Err(format!(
            "unsupported OCLOB_PQC_PRODUCER_MODE '{other}' (expected 'peer' or 'coordinator')"
        )),
    }
}
