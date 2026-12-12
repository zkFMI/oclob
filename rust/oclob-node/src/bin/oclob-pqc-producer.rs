//! Production pinned-mTLS JSON-RPC server binary for `oclob.producePqcSettlementBundle`.
//!
//! Binds a mutual-TLS listener enforcing exact market-worker client certificate SHA-256
//! pinning and `PqcMode::On` deployment policy validation.

use oclob_node::deployment_policy::require_installed_proof_backend;
use oclob_node::market_network::MarketServiceConfig;
use oclob_node::network::{ClusterPublicConfig, server_tls_context};
use oclob_node::pqc_producer_server::PinnedTlsJsonRpcServer;
use serde::de::DeserializeOwned;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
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

fn main() {
    if let Err(e) = run() {
        eprintln!("oclob-pqc-producer failed: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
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
    let client_pin_hex = std::env::var("OCLOB_PQC_PRODUCER_CLIENT_CERT_SHA256")
        .map_err(|_| "OCLOB_PQC_PRODUCER_CLIENT_CERT_SHA256 is required".to_owned())?;
    let expected_client_pin = parse_hex_32(&client_pin_hex, "OCLOB_PQC_PRODUCER_CLIENT_CERT_SHA256")?;
    let tls = server_tls_context(
        "/pqc-producer-identity/tls.pem",
        "/pqc-producer-identity/tls-key.pem",
        "/public/ca.pem",
    )
    .map_err(|e| e.to_string())?;
    let expected_policy = config.deployment_crypto_policy.clone();

    let server = PinnedTlsJsonRpcServer::start(
        bind_addr,
        tls,
        expected_client_pin,
        Duration::from_secs(300),
        move |method, params| {
            if method != "oclob.producePqcSettlementBundle" {
                return Err(format!("unsupported PQC producer RPC method {method}"));
            }
            let req_policy: zkfmi_crypto::mode::DeploymentCryptoPolicy =
                serde_json::from_value(params["policy"].clone()).map_err(|e| e.to_string())?;
            expected_policy
                .require_same(&req_policy)
                .map_err(|_| "PQC producer request deployment policy mismatch".to_owned())?;
            Err(
                "live distributed 7-node reservation share enrollment is required before serving fills"
                    .into(),
            )
        },
    )?;
    eprintln!(
        "oclob-pqc-producer pinned mTLS listener ready on {}",
        server.address()
    );
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}
