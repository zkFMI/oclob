//! Production multi-process / multi-host distributed 7-node PQC settlement services.
//!
//! Splits custody cleanly across 7 independent venue peer services and 1 stateless
//! coordinator:
//! - [`PqcVenuePeerService`] (`oclob-pqc-producer --mode peer`):
//!   Holds ONLY its own `node_index`, its own `venue::Node`, its own `HybridSigner`,
//!   and its own locally persisted reservation share store. Exposes pinned PQ-mTLS
//!   RPCs (`oclob.enrollPqcReservationShare`, `oclob.executePqcFillPeer`) and runs
//!   `PqMeshChannel` + `draft_fill_node` + `prove_fill_node` directly against the
//!   other 6 remote peer hosts.
//! - [`DistributedPqcProducerCoordinator`] (`oclob-pqc-producer --mode coordinator`):
//!   Holds ZERO reservation shares and ZERO venue node keys. Fans out agreed slot
//!   shares over pinned PQ-mTLS to the 7 remote peers, verifies all 7 peers produce
//!   identical `(TransitionStatement, proof)`, proves `PqcMatchSettlementProof`,
//!   authorizes `Begin`/`ProofChunk*`/`Commit`, verifies `bundle.verify_all(...)`,
//!   and returns the verified [`PqcRoundSettlementBundle`].

use crate::edge_client::AgreedRoundExecution;
use crate::executor::RoundPlan;
use crate::network::{ClientTlsConfig, ServerTlsConfig};
use crate::pqc_producer::{
    canonical_pqc_operation_id, encode_action_params, mesh_session_id, PqcActionAuthorizer,
};
use crate::pqc_producer_server::PinnedTlsJsonRpcServer;
use crate::pqc_rpc::{PinnedTlsJsonRpcClient, MAX_PRODUCER_RESPONSE_BYTES};
use crate::pqc_settlement::{
    canonical_market_id, canonical_match_id, PqcMatchSettlementProof, PqcRoundSettlementBundle,
    PqcSlotSettlement,
};
use defmi::pqc_notes::venue::transport::{
    draft_fill_node, prove_fill_node, NodeFillShares, PqMeshChannel, PqVenuePeer,
};
use defmi::pqc_notes::venue::{self, FillTerms};
use defmi::pqc_notes::{Digest512, Reservation, TransitionStatement};
use defmi_avalanche_vm::research_pqc_notes::{
    Action, BasisRequest, ProofChunk, TransitionRequest, PROOF_CHUNK_BYTES,
};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zkfmi_crypto::backend::{Ed25519Signer, MlDsa65Signer};
use zkfmi_crypto::hybrid::signature::HybridSigner;
use zkfmi_crypto::mode::{DeploymentCryptoPolicy, ProofSecurity};
use zkfmi_crypto::pqc_proof::AmountOpening;
use zkfmi_crypto::traits::Signer as _;

pub const ENROLL_SHARE_METHOD: &str = "oclob.enrollPqcReservationShare";
pub const EXECUTE_FILL_PEER_METHOD: &str = "oclob.executePqcFillPeer";
pub const REGISTER_SLOT_RESERVATIONS_METHOD: &str = "oclob.registerPqcSlotReservations";
pub const PRODUCE_BUNDLE_METHOD: &str = "oclob.producePqcSettlementBundle";

fn check_private_file_permissions(path: &Path) -> Result<(), String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("failed to stat private key file {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "private key file {} must have owner-only permissions (0600)",
            path.display()
        ));
    }
    Ok(())
}

fn parse_hex_exact<const N: usize>(value: &str, label: &str) -> Result<[u8; N], String> {
    let bytes = hex::decode(value.trim()).map_err(|e| format!("invalid hex for {label}: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be exactly {N} bytes"))
}

/// On-disk single-node identity material for one independent venue peer process.
/// Each host stores ONLY its own `node_index`, its own common keys, and its own
/// transport `HybridSigner` seeds (32-byte Ed25519 seed + 32-byte ML-DSA-65 seed).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqcPeerIdentityFile {
    pub node_index: usize,
    pub venue_common_keys_hex: Vec<Option<String>>,
    pub transport_ed25519_seed_hex: String,
    pub transport_mldsa65_seed_hex: String,
}

impl PqcPeerIdentityFile {
    pub fn from_node_and_seeds(
        node_index: usize,
        node: &venue::Node,
        ed25519_seed: &[u8; 32],
        mldsa65_seed: &[u8; 32],
    ) -> Self {
        let venue_common_keys_hex = node
            .common_keys()
            .iter()
            .map(|opt| opt.map(hex::encode))
            .collect();
        Self {
            node_index,
            venue_common_keys_hex,
            transport_ed25519_seed_hex: hex::encode(ed25519_seed),
            transport_mldsa65_seed_hex: hex::encode(mldsa65_seed),
        }
    }

    pub fn write_secure(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let encoded = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| e.to_string())?;
        file.write_all(&encoded).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn read_secure(path: &Path) -> Result<Self, String> {
        check_private_file_permissions(path)?;
        let bytes = fs::read(path).map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())
    }

    pub fn into_node_and_signer(self) -> Result<(usize, venue::Node, HybridSigner), String> {
        if self.node_index >= venue::ACCESS.parties {
            return Err(format!("invalid PQC venue node index {}", self.node_index));
        }
        let keys: Vec<Option<[u8; 32]>> = self
            .venue_common_keys_hex
            .iter()
            .map(|opt| {
                opt.as_deref()
                    .map(|h| parse_hex_exact::<32>(h, "venueCommonKeysHex"))
                    .transpose()
            })
            .collect::<Result<Vec<_>, _>>()?;
        let node = venue::Node::from_common_keys(keys)?;
        let ed_seed =
            parse_hex_exact::<32>(&self.transport_ed25519_seed_hex, "transportEd25519SeedHex")?;
        let ml_seed =
            parse_hex_exact::<32>(&self.transport_mldsa65_seed_hex, "transportMldsa65SeedHex")?;
        let signer = HybridSigner::new(
            Ed25519Signer::from_seed(&ed_seed),
            MlDsa65Signer::from_seed(&ml_seed),
        );
        Ok((self.node_index, node, signer))
    }
}

/// Durable single-node reservation share store holding ONLY this node's share
/// per enrolled reservation ID.
struct NodeShareDirectory {
    dir: PathBuf,
    shares: BTreeMap<String, Vec<u64>>,
}

impl NodeShareDirectory {
    fn open(dir: PathBuf) -> Result<Self, String> {
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        let mut shares = BTreeMap::new();
        for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if stem.len() != 128 || hex::decode(stem).is_err() {
                continue;
            }
            check_private_file_permissions(&path)?;
            let bytes = fs::read(&path).map_err(|e| e.to_string())?;
            let share: Vec<u64> = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            shares.insert(stem.to_owned(), share);
        }
        Ok(Self { dir, shares })
    }

    fn enroll(&mut self, reservation_id: Digest512, share: Vec<u64>) -> Result<(), String> {
        if share.is_empty() {
            return Err("enrolled PQC reservation share cannot be empty".into());
        }
        let key = hex::encode(reservation_id.as_bytes());
        if let Some(existing) = self.shares.get(&key) {
            if existing == &share {
                return Ok(());
            }
            return Err(format!(
                "conflicting PQC reservation share enrollment for {key}"
            ));
        }
        let tmp_path = self.dir.join(format!("{key}.tmp"));
        let final_path = self.dir.join(format!("{key}.json"));
        let encoded = serde_json::to_vec(&share).map_err(|e| e.to_string())?;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| e.to_string())?;
        file.write_all(&encoded).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        fs::rename(&tmp_path, &final_path).map_err(|e| e.to_string())?;
        self.shares.insert(key, share);
        Ok(())
    }

    fn get(&self, reservation_id: &Digest512) -> Result<Vec<u64>, String> {
        let key = hex::encode(reservation_id.as_bytes());
        self.shares.get(&key).cloned().ok_or_else(|| {
            format!("no enrolled PQC reservation share on this peer for reservation {key}")
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WirePeerEndpoint {
    index: usize,
    addr: String,
    signing_public_key_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExecuteFillPeerParams {
    policy: DeploymentCryptoPolicy,
    canonical_parent_hex: String,
    operation_id_hex: String,
    round_id_hex: String,
    slot: u16,
    public_output_digest_hex: String,
    securities: Reservation,
    cash: Reservation,
    session_id_hex: String,
    peers: Vec<WirePeerEndpoint>,
    amount_share: Vec<u64>,
    price_share: Vec<u64>,
}

/// Independent single-party venue peer service holding ONLY one node's keys and shares.
pub struct PqcVenuePeerService {
    mesh_addr: SocketAddr,
    mesh_signing_public_key: Vec<u8>,
    rpc_server: PinnedTlsJsonRpcServer,
}

impl PqcVenuePeerService {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        expected_policy: DeploymentCryptoPolicy,
        node_index: usize,
        venue_node: venue::Node,
        transport_signer: HybridSigner,
        share_dir: PathBuf,
        mesh_bind: SocketAddr,
        rpc_bind: SocketAddr,
        server_tls: ServerTlsConfig,
        expected_coordinator_cert_sha256: [u8; 32],
        timeout: Duration,
    ) -> Result<Self, String> {
        expected_policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| "PqcVenuePeerService requires PqcMode::On".to_owned())?;
        if node_index >= venue::ACCESS.parties {
            return Err(format!("invalid PQC venue peer index {node_index}"));
        }
        let mesh_listener = TcpListener::bind(mesh_bind).map_err(|e| e.to_string())?;
        let mesh_addr = mesh_listener.local_addr().map_err(|e| e.to_string())?;
        let mesh_signing_public_key = transport_signer.public_key();
        let shares = Arc::new(Mutex::new(NodeShareDirectory::open(share_dir)?));
        let mesh_listener = Arc::new(Mutex::new(mesh_listener));
        let venue_node = Arc::new(venue_node);
        let transport_signer = Arc::new(transport_signer);

        let rpc_server = PinnedTlsJsonRpcServer::start(
            rpc_bind,
            server_tls,
            expected_coordinator_cert_sha256,
            timeout,
            move |method, params| match method.as_str() {
                ENROLL_SHARE_METHOD => {
                    let res_id_hex = params
                        .get("reservationIdHex")
                        .and_then(Value::as_str)
                        .ok_or("missing reservationIdHex")?;
                    let res_id = Digest512::from_bytes(parse_hex_exact::<64>(
                        res_id_hex,
                        "reservationIdHex",
                    )?);
                    let share: Vec<u64> = serde_json::from_value(
                        params.get("share").cloned().ok_or("missing share")?,
                    )
                    .map_err(|e| format!("invalid share payload: {e}"))?;
                    shares
                        .lock()
                        .map_err(|_| "peer share store mutex poisoned".to_owned())?
                        .enroll(res_id, share)?;
                    Ok(json!({ "enrolled": true, "nodeIndex": node_index }))
                }
                EXECUTE_FILL_PEER_METHOD => {
                    let req: ExecuteFillPeerParams = serde_json::from_value(params)
                        .map_err(|e| format!("invalid executePqcFillPeer params: {e}"))?;
                    expected_policy
                        .require_same(&req.policy)
                        .map_err(|_| "peer fill request deployment policy mismatch".to_owned())?;
                    let canonical_parent =
                        parse_hex_exact::<32>(&req.canonical_parent_hex, "canonicalParentHex")?;
                    let operation_id = Digest512::from_bytes(parse_hex_exact::<64>(
                        &req.operation_id_hex,
                        "operationIdHex",
                    )?);
                    let round_id = parse_hex_exact::<32>(&req.round_id_hex, "roundIdHex")?;
                    let public_output_digest = parse_hex_exact::<32>(
                        &req.public_output_digest_hex,
                        "publicOutputDigestHex",
                    )?;
                    let session_id = parse_hex_exact::<32>(&req.session_id_hex, "sessionIdHex")?;

                    let pq_peers: Vec<PqVenuePeer> = req
                        .peers
                        .iter()
                        .map(|p| -> Result<PqVenuePeer, String> {
                            Ok(PqVenuePeer {
                                index: p.index,
                                addr: p
                                    .addr
                                    .parse()
                                    .map_err(|e| format!("invalid peer mesh addr: {e}"))?,
                                signing_public_key: hex::decode(p.signing_public_key_hex.trim())
                                    .map_err(|e| format!("invalid peer signing key hex: {e}"))?,
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()?;

                    let (sec_share, cash_share) = {
                        let guard = shares
                            .lock()
                            .map_err(|_| "peer share store mutex poisoned".to_owned())?;
                        (
                            guard.get(&req.securities.head.reservation_id)?,
                            guard.get(&req.cash.head.reservation_id)?,
                        )
                    };

                    let fill_terms = FillTerms {
                        canonical_parent,
                        operation_id,
                        round_id,
                        slot: req.slot,
                        public_output_digest,
                        securities: &req.securities,
                        cash: &req.cash,
                    };
                    let reservations = [req.securities.clone(), req.cash.clone()];
                    let input = NodeFillShares {
                        securities: sec_share.as_slice(),
                        cash: cash_share.as_slice(),
                        amount: req.amount_share.as_slice(),
                        price: req.price_share.as_slice(),
                    };

                    let listener = mesh_listener
                        .lock()
                        .map_err(|_| "peer mesh listener mutex poisoned".to_owned())?;
                    let mut channel = PqMeshChannel::connect(
                        node_index,
                        session_id,
                        transport_signer.as_ref(),
                        &listener,
                        &pq_peers,
                        timeout,
                    )?;
                    let (statement, _own_out, _draft_traffic) = draft_fill_node(
                        &req.policy,
                        &fill_terms,
                        node_index,
                        venue_node.as_ref(),
                        input,
                        &mut channel,
                        &mut OsRng,
                    )?;
                    let (proof, _prove_traffic) = prove_fill_node(
                        &statement,
                        &reservations,
                        node_index,
                        venue_node.as_ref(),
                        input,
                        &mut channel,
                        &mut OsRng,
                    )?;
                    Ok(json!({
                        "statement": statement,
                        "proofHex": hex::encode(&proof),
                    }))
                }
                other => Err(format!("unsupported PQC venue peer method {other}")),
            },
        )?;

        Ok(Self {
            mesh_addr,
            mesh_signing_public_key,
            rpc_server,
        })
    }

    pub fn rpc_address(&self) -> SocketAddr {
        self.rpc_server.address()
    }

    pub fn rpc_url(&self, host: &str) -> String {
        self.rpc_server.url(host)
    }

    pub fn mesh_addr(&self) -> SocketAddr {
        self.mesh_addr
    }

    pub fn mesh_signing_public_key(&self) -> &[u8] {
        &self.mesh_signing_public_key
    }
}

/// Public connection manifest for one remote [`PqcVenuePeerService`].
/// Contains ZERO secret shares and ZERO private keys.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemotePqcPeerConfig {
    pub index: usize,
    pub rpc_url: String,
    pub rpc_cert_sha256_hex: String,
    pub mesh_addr: String,
    pub mesh_signing_public_key_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicSlotReservations {
    pub slot: usize,
    pub securities: Reservation,
    pub cash: Reservation,
}

struct RemotePeerClient {
    config: RemotePqcPeerConfig,
    rpc: PinnedTlsJsonRpcClient,
}

/// Stateless distributed PQC settlement bundle coordinator.
/// Holds ZERO reservation shares and ZERO venue node private keys: orchestrates
/// 7 remote [`PqcVenuePeerService`] nodes over pinned PQ-mTLS + `PqMeshChannel`.
pub struct DistributedPqcProducerCoordinator {
    rpc_server: PinnedTlsJsonRpcServer,
}

impl DistributedPqcProducerCoordinator {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        expected_policy: DeploymentCryptoPolicy,
        base_asset: [u8; 32],
        quote_asset: [u8; 32],
        peer_configs: Vec<RemotePqcPeerConfig>,
        peer_client_tls: ClientTlsConfig,
        action_authorizer: Arc<Mutex<dyn PqcActionAuthorizer + Send>>,
        bind_addr: SocketAddr,
        server_tls: ServerTlsConfig,
        expected_worker_cert_sha256: [u8; 32],
        timeout: Duration,
    ) -> Result<Self, String> {
        expected_policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| "DistributedPqcProducerCoordinator requires PqcMode::On".to_owned())?;
        let parties = venue::ACCESS.parties;
        if peer_configs.len() != parties {
            return Err(format!(
                "distributed PQC coordinator requires exactly {parties} remote peers, got {}",
                peer_configs.len()
            ));
        }
        let mut sorted = peer_configs;
        sorted.sort_by_key(|p| p.index);
        for (expected_idx, peer) in sorted.iter().enumerate() {
            if peer.index != expected_idx {
                return Err(format!(
                    "remote PQC peer index mismatch: expected {expected_idx}, got {}",
                    peer.index
                ));
            }
        }
        let peer_clients: Arc<Vec<RemotePeerClient>> = Arc::new(
            sorted
                .into_iter()
                .map(|cfg| -> Result<RemotePeerClient, String> {
                    let pin = parse_hex_exact::<32>(&cfg.rpc_cert_sha256_hex, "rpcCertSha256Hex")?;
                    let rpc = PinnedTlsJsonRpcClient::new(
                        &cfg.rpc_url,
                        peer_client_tls.clone(),
                        pin,
                        timeout,
                        MAX_PRODUCER_RESPONSE_BYTES,
                    )?;
                    Ok(RemotePeerClient { config: cfg, rpc })
                })
                .collect::<Result<Vec<_>, _>>()?,
        );
        let wire_peers: Arc<Vec<WirePeerEndpoint>> = Arc::new(
            peer_clients
                .iter()
                .map(|p| WirePeerEndpoint {
                    index: p.config.index,
                    addr: p.config.mesh_addr.clone(),
                    signing_public_key_hex: p.config.mesh_signing_public_key_hex.clone(),
                })
                .collect(),
        );
        let slot_reservations: Arc<Mutex<BTreeMap<([u8; 32], usize), (Reservation, Reservation)>>> =
            Arc::new(Mutex::new(BTreeMap::new()));

        let rpc_server = PinnedTlsJsonRpcServer::start(
            bind_addr,
            server_tls,
            expected_worker_cert_sha256,
            timeout,
            move |method, params| match method.as_str() {
                REGISTER_SLOT_RESERVATIONS_METHOD => {
                    let round_id_hex = params
                        .get("roundIdHex")
                        .and_then(Value::as_str)
                        .ok_or("missing roundIdHex")?;
                    let round_id = parse_hex_exact::<32>(round_id_hex, "roundIdHex")?;
                    let slot = params
                        .get("slot")
                        .and_then(Value::as_u64)
                        .ok_or("missing slot")? as usize;
                    let securities: Reservation = serde_json::from_value(
                        params
                            .get("securities")
                            .cloned()
                            .ok_or("missing securities reservation")?,
                    )
                    .map_err(|e| e.to_string())?;
                    let cash: Reservation = serde_json::from_value(
                        params
                            .get("cash")
                            .cloned()
                            .ok_or("missing cash reservation")?,
                    )
                    .map_err(|e| e.to_string())?;
                    slot_reservations
                        .lock()
                        .map_err(|_| "slot reservation registry poisoned".to_owned())?
                        .insert((round_id, slot), (securities, cash));
                    Ok(json!({ "registered": true }))
                }
                PRODUCE_BUNDLE_METHOD => {
                    let req_policy: DeploymentCryptoPolicy = serde_json::from_value(
                        params.get("policy").cloned().ok_or("missing policy")?,
                    )
                    .map_err(|e| e.to_string())?;
                    expected_policy.require_same(&req_policy).map_err(|_| {
                        "PQC producer request deployment policy mismatch".to_owned()
                    })?;
                    let req_base = parse_hex_exact::<32>(
                        params
                            .get("baseAsset")
                            .and_then(Value::as_str)
                            .ok_or("missing baseAsset hex string")?,
                        "baseAsset",
                    )?;
                    let req_quote = parse_hex_exact::<32>(
                        params
                            .get("quoteAsset")
                            .and_then(Value::as_str)
                            .ok_or("missing quoteAsset hex string")?,
                        "quoteAsset",
                    )?;
                    if req_base != base_asset || req_quote != quote_asset {
                        return Err("PQC producer request asset pair mismatch".into());
                    }
                    let plan: RoundPlan =
                        serde_json::from_value(params.get("plan").cloned().ok_or("missing plan")?)
                            .map_err(|e| e.to_string())?;
                    let execution: AgreedRoundExecution = serde_json::from_value(
                        params
                            .get("execution")
                            .cloned()
                            .ok_or("missing execution")?,
                    )
                    .map_err(|e| e.to_string())?;
                    let slots: Vec<usize> = serde_json::from_value(
                        params.get("slots").cloned().ok_or("missing slots")?,
                    )
                    .map_err(|e| e.to_string())?;
                    let inline_reservations: BTreeMap<usize, (Reservation, Reservation)> =
                        if let Some(val) = params.get("slotReservations") {
                            let list: Vec<PublicSlotReservations> =
                                serde_json::from_value(val.clone()).map_err(|e| e.to_string())?;
                            list.into_iter()
                                .map(|r| (r.slot, (r.securities, r.cash)))
                                .collect()
                        } else {
                            BTreeMap::new()
                        };

                    let bundle = produce_via_remote_peers(
                        &req_policy,
                        base_asset,
                        quote_asset,
                        &plan,
                        &execution,
                        &slots,
                        &inline_reservations,
                        &slot_reservations,
                        &peer_clients,
                        &wire_peers,
                        &action_authorizer,
                    )?;
                    serde_json::to_value(&bundle).map_err(|e| e.to_string())
                }
                other => Err(format!(
                    "unsupported PQC producer coordinator method {other}"
                )),
            },
        )?;

        Ok(Self { rpc_server })
    }

    pub fn address(&self) -> SocketAddr {
        self.rpc_server.address()
    }

    pub fn url(&self, host: &str) -> String {
        self.rpc_server.url(host)
    }
}

#[allow(clippy::too_many_arguments)]
fn produce_via_remote_peers(
    policy: &DeploymentCryptoPolicy,
    base_asset: [u8; 32],
    quote_asset: [u8; 32],
    plan: &RoundPlan,
    execution: &AgreedRoundExecution,
    slots: &[usize],
    inline_reservations: &BTreeMap<usize, (Reservation, Reservation)>,
    registered_reservations: &Arc<Mutex<BTreeMap<([u8; 32], usize), (Reservation, Reservation)>>>,
    peer_clients: &Arc<Vec<RemotePeerClient>>,
    wire_peers: &Arc<Vec<WirePeerEndpoint>>,
    action_authorizer: &Arc<Mutex<dyn PqcActionAuthorizer + Send>>,
) -> Result<PqcRoundSettlementBundle, String> {
    if slots.is_empty() {
        return Err("cannot produce PQC settlement bundle for empty slot list".into());
    }
    let output = execution
        .receipts
        .first()
        .ok_or("market execution has no node receipts")?
        .public_output_sha256;
    if execution
        .receipts
        .iter()
        .any(|r| r.public_output_sha256 != output)
    {
        return Err("node receipts disagree on public_output_sha256".into());
    }
    let market_id = canonical_market_id(&base_asset, &quote_asset);
    let mut produced_slots = Vec::with_capacity(slots.len());

    for &slot in slots {
        let slot_result = execution
            .result
            .slots
            .get(slot)
            .ok_or("matched slot missing from execution result")?;
        if !slot_result.matched || slot_result.trade_quantity == 0 || slot_result.trade_price == 0 {
            return Err(format!("agreed slot {slot} is not a positive matched fill"));
        }
        let (securities, cash) = if let Some(pair) = inline_reservations.get(&slot) {
            pair.clone()
        } else {
            registered_reservations
                .lock()
                .map_err(|_| "slot reservation registry poisoned".to_owned())?
                .get(&(plan.round_id, slot))
                .cloned()
                .ok_or_else(|| {
                    format!(
                        "no public PQC reservations registered for round {} slot {slot}",
                        hex::encode(plan.round_id)
                    )
                })?
        };
        if securities.head.asset_id != base_asset || cash.head.asset_id != quote_asset {
            return Err(format!(
                "slot {slot} reservation assets do not match market pair"
            ));
        }

        let quantity = slot_result.trade_quantity;
        let price = slot_result.trade_price;
        let notional = quantity
            .checked_mul(price)
            .ok_or("OCLOB PQC fill quantity * price overflow")?;
        let operation_id =
            canonical_pqc_operation_id(policy, market_id, plan.round_id, slot, output)?;
        let slot_u16 = u16::try_from(slot).map_err(|_| "matched slot exceeds u16 range")?;
        let amount_shares = venue::deal_number(quantity, &mut OsRng)?;
        let price_shares = venue::deal_number(price, &mut OsRng)?;
        let canonical_parent = {
            let mut auth = action_authorizer
                .lock()
                .map_err(|_| "action authorizer mutex poisoned".to_owned())?;
            auth.current_canonical_root()?
        };
        let session_id = mesh_session_id(operation_id, b"fill");

        // Fan out to the 7 remote peer services in parallel over pinned PQ-mTLS.
        // Each peer receives ONLY its own (amount_share, price_share) and uses ONLY
        // its own locally enrolled reservation shares and venue keys.
        let peer_results: Vec<(TransitionStatement, Vec<u8>)> = std::thread::scope(|scope| {
            let handles = peer_clients
                .iter()
                .enumerate()
                .map(|(idx, client)| {
                    let req = ExecuteFillPeerParams {
                        policy: policy.clone(),
                        canonical_parent_hex: hex::encode(canonical_parent),
                        operation_id_hex: hex::encode(operation_id.as_bytes()),
                        round_id_hex: hex::encode(plan.round_id),
                        slot: slot_u16,
                        public_output_digest_hex: hex::encode(output),
                        securities: securities.clone(),
                        cash: cash.clone(),
                        session_id_hex: hex::encode(session_id),
                        peers: wire_peers.as_ref().clone(),
                        amount_share: amount_shares[idx].to_vec(),
                        price_share: price_shares[idx].to_vec(),
                    };
                    scope.spawn(move || -> Result<(TransitionStatement, Vec<u8>), String> {
                        let params = serde_json::to_value(&req).map_err(|e| e.to_string())?;
                        let resp = client.rpc.call(EXECUTE_FILL_PEER_METHOD, params)?;
                        let statement: TransitionStatement = serde_json::from_value(
                            resp.get("statement")
                                .cloned()
                                .ok_or("peer executePqcFillPeer response missing statement")?,
                        )
                        .map_err(|e| e.to_string())?;
                        let proof_hex = resp
                            .get("proofHex")
                            .and_then(Value::as_str)
                            .ok_or("peer executePqcFillPeer response missing proofHex")?;
                        let proof = hex::decode(proof_hex).map_err(|e| e.to_string())?;
                        Ok((statement, proof))
                    })
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .map_err(|_| "remote PQC peer dispatch thread panicked".to_owned())?
                })
                .collect::<Result<Vec<_>, _>>()
        })?;

        let (first_stmt, first_proof) = &peer_results[0];
        if peer_results
            .iter()
            .any(|(s, p)| s != first_stmt || p != first_proof)
        {
            return Err(
                "remote 7-node PQC venue peers disagreed on Fill statement or proof".into(),
            );
        }
        let fill_statement = first_stmt.clone();
        let fill_proof = first_proof.clone();
        let statement_digest = fill_statement.digest()?;

        let match_id = canonical_match_id(plan.round_id, slot, output);
        let match_proof = PqcMatchSettlementProof::prove(
            policy.clone(),
            market_id,
            match_id,
            *securities.head.reservation_id.as_bytes(),
            *cash.head.reservation_id.as_bytes(),
            *statement_digest.as_bytes(),
            AmountOpening::generate(quantity).map_err(|e| e.to_string())?,
            AmountOpening::generate(price).map_err(|e| e.to_string())?,
            AmountOpening::generate(notional).map_err(|e| e.to_string())?,
        )?;

        let transition_request = TransitionRequest::new(
            fill_statement,
            BasisRequest::Reservations {
                reservation_ids: vec![securities.head.reservation_id, cash.head.reservation_id],
            },
            &fill_proof,
        );
        let proof_sha512 = transition_request.proof_sha512;

        let mut auth = action_authorizer
            .lock()
            .map_err(|_| "action authorizer mutex poisoned".to_owned())?;
        let begin_action = Action::begin(transition_request);
        let (begin_before, begin_approval) = auth.approve_action(&begin_action)?;
        let begin_params = encode_action_params(&begin_action, &begin_approval, begin_before)?;

        let chunk_count = fill_proof.len().div_ceil(PROOF_CHUNK_BYTES);
        let mut chunk_params = Vec::with_capacity(chunk_count);
        for index in 0..chunk_count {
            let chunk = ProofChunk::from_proof(operation_id, &fill_proof, index as u32)?;
            let chunk_action = Action::Chunk(chunk);
            let (chunk_before, chunk_approval) = auth.approve_action(&chunk_action)?;
            chunk_params.push(encode_action_params(
                &chunk_action,
                &chunk_approval,
                chunk_before,
            )?);
        }

        let commit_action = Action::Commit(operation_id);
        let (commit_before, commit_approval) = auth.approve_action(&commit_action)?;
        let commit_params = encode_action_params(&commit_action, &commit_approval, commit_before)?;
        drop(auth);

        produced_slots.push(PqcSlotSettlement {
            slot,
            operation_id_hex: hex::encode(operation_id.as_bytes()),
            statement_digest_hex: hex::encode(statement_digest.as_bytes()),
            proof_sha512_hex: hex::encode(proof_sha512.as_bytes()),
            proof: match_proof,
            begin_params,
            chunk_params,
            commit_params,
        });
    }

    let bundle = PqcRoundSettlementBundle {
        round_id: plan.round_id,
        public_output_sha256: output,
        slots: produced_slots,
    };
    bundle.verify_all(policy, market_id, plan.round_id, output, slots, execution)?;
    Ok(bundle)
}
