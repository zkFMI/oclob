use super::*;

pub(super) fn serve_connection(
    stream: TcpStream,
    tls: ServerTlsConfig,
    principals: Arc<BTreeMap<Digest32, Principal>>,
    runtime: Arc<NodeRuntime>,
    timeout: Duration,
    minimum_response_time: Duration,
) {
    let started = Instant::now();
    let result = (|| -> Result<(), NetworkError> {
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let mut stream = tls
            .acceptor
            .accept(stream)
            .map_err(|_| NetworkError::TlsHandshake)?;
        let certificate = stream
            .ssl()
            .peer_certificate()
            .ok_or(NetworkError::TlsPeer)?;
        let fingerprint = certificate_fingerprint(&certificate.to_der()?);
        let principal = principals
            .get(&fingerprint)
            .ok_or(NetworkError::Unauthorized)?;
        let mut request = vec![0_u8; REQUEST_RECORD_BYTES];
        stream.read_exact(&mut request)?;
        let request: NodeRequest = decode_record(REQUEST_MAGIC, &request)?;
        let response = dispatch(principal, request, &runtime);
        let elapsed = started.elapsed();
        if elapsed < minimum_response_time {
            thread::sleep(minimum_response_time - elapsed);
        }
        let record = encode_record::<_, RESPONSE_RECORD_BYTES>(RESPONSE_MAGIC, &response)?;
        stream.write_all(&record)?;
        stream.flush()?;
        Ok(())
    })();
    let _ = result;
}

pub(super) fn dispatch(
    principal: &Principal,
    request: NodeRequest,
    runtime: &NodeRuntime,
) -> NodeResponse {
    match dispatch_checked(principal, request, runtime) {
        Ok(response) => response,
        Err(error) => NodeResponse::Rejected {
            code: error.public_code().into(),
        },
    }
}

pub(super) fn dispatch_checked(
    principal: &Principal,
    request: NodeRequest,
    runtime: &NodeRuntime,
) -> Result<NodeResponse, NetworkError> {
    let now = unix_seconds()?;
    match request {
        NodeRequest::Ingest {
            manifest,
            sealed,
            sealed_capability_key_share,
        } => {
            require_role(principal, PeerRole::Participant)?;
            let manifest = *manifest;
            let receipt = {
                let mut store = runtime.store.lock().map_err(|_| NetworkError::State)?;
                store
                    .ingest(manifest.clone(), sealed, sealed_capability_key_share, now)
                    .map_err(|_| NetworkError::Admission)?;
                store
                    .admission_receipt(&manifest, &runtime.receipt_signing_key)
                    .map_err(|_| NetworkError::State)?
            };
            Ok(NodeResponse::Ingested {
                receipt: Box::new(receipt),
            })
        }
        NodeRequest::Vote {
            market_id,
            sequence,
            commitment,
            previous_certificate,
            expires_at,
        } => {
            require_role(principal, PeerRole::Coordinator)?;
            let _guard = runtime
                .execute_lock
                .lock()
                .map_err(|_| NetworkError::State)?;
            let (statement_digest, node_id) = {
                let mut store = runtime.store.lock().map_err(|_| NetworkError::State)?;
                let statement_digest = store
                    .record_order_vote(
                        &market_id,
                        sequence,
                        commitment,
                        previous_certificate,
                        expires_at,
                        now,
                    )
                    .map_err(|_| NetworkError::Ordering)?;
                let node_id = store
                    .status()
                    .map_err(|_| NetworkError::State)?
                    .party
                    .checked_add(1)
                    .ok_or(NetworkError::State)?;
                (statement_digest, node_id)
            };
            Ok(NodeResponse::Voted {
                vote: OrderVote {
                    node_id,
                    statement_digest,
                    signature: runtime
                        .receipt_signing_key
                        .try_sign(&statement_digest)
                        .map_err(|_| NetworkError::Ordering)?
                        .to_bytes()
                        .to_vec(),
                },
            })
        }
        NodeRequest::Execute { plan } => {
            require_role(principal, PeerRole::Coordinator)?;
            plan.verify_ordering(runtime.ordering_policy, &runtime.ordering_keys, now)
                .map_err(|_| NetworkError::Plan)?;
            if plan.coordinator != principal.application_key {
                return Err(NetworkError::Unauthorized);
            }
            let _guard = runtime
                .execute_lock
                .lock()
                .map_err(|_| NetworkError::State)?;
            runtime
                .store
                .lock()
                .map_err(|_| NetworkError::State)?
                .accept_order_certificate(
                    &plan.ordering_certificate,
                    runtime.ordering_policy,
                    &runtime.ordering_keys,
                    now,
                )
                .map_err(|_| NetworkError::Ordering)?;
            if let Some(receipt) = runtime
                .store
                .lock()
                .map_err(|_| NetworkError::State)?
                .completed_round(plan.round_id)
            {
                return Ok(NodeResponse::Executed {
                    receipt: Box::new(receipt),
                });
            }
            let prepared = runtime
                .store
                .lock()
                .map_err(|_| NetworkError::State)?
                .prepare_round(&plan.market_id, &plan.resting, plan.arriving, now)
                .map_err(|_| NetworkError::RoundInput)?;
            let executor = runtime
                .executor
                .as_ref()
                .ok_or(NetworkError::RuntimeDisabled)?;
            let receipt = executor
                .lock()
                .map_err(|_| NetworkError::State)?
                .execute(&prepared, &plan)
                .map_err(|error| {
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "event": "mpc_execution_failed",
                            "party": prepared.party(),
                            "round_id": hex::encode(plan.round_id),
                            "error": error.to_string(),
                        })
                    );
                    NetworkError::Execution
                })?;
            runtime
                .store
                .lock()
                .map_err(|_| NetworkError::State)?
                .record_completed_round(receipt.clone())
                .map_err(|_| NetworkError::State)?;
            Ok(NodeResponse::Executed {
                receipt: Box::new(receipt),
            })
        }
        NodeRequest::Release {
            plan,
            order_commitment,
        } => {
            require_role(principal, PeerRole::Settlement)?;
            let plan = *plan;
            plan.verify_ordering(runtime.ordering_policy, &runtime.ordering_keys, now)
                .map_err(|_| NetworkError::Plan)?;
            let (party, capability_key_share, public_output_sha256) = {
                let store = runtime.store.lock().map_err(|_| NetworkError::State)?;
                let party = store.status().map_err(|_| NetworkError::State)?.party;
                let (share, output) = store
                    .release_capability_key_share(&plan, order_commitment, now)
                    .map_err(|_| NetworkError::Release)?;
                (party, share, output)
            };
            let release = NodeCapabilityRelease::sign(
                party,
                order_commitment,
                &plan,
                public_output_sha256,
                capability_key_share,
                &runtime.receipt_signing_key,
            )?;
            Ok(NodeResponse::Released {
                release: Box::new(release),
            })
        }
        NodeRequest::FinalizePrivateState { plan, finality } => {
            require_role(principal, PeerRole::Settlement)?;
            let plan = *plan;
            plan.verify_ordering(runtime.ordering_policy, &runtime.ordering_keys, now)
                .map_err(|_| NetworkError::Plan)?;
            let receipt = {
                let mut store = runtime.store.lock().map_err(|_| NetworkError::State)?;
                store
                    .finalize_private_round(&plan, &finality, &runtime.receipt_signing_key)
                    .map_err(|_| NetworkError::State)?
            };
            Ok(NodeResponse::PrivateStateFinalized {
                receipt: Box::new(receipt),
            })
        }
        NodeRequest::StageLifecycle { command } => {
            require_role(principal, PeerRole::Coordinator)?;
            let _guard = runtime
                .execute_lock
                .lock()
                .map_err(|_| NetworkError::State)?;
            let digest = runtime
                .store
                .lock()
                .map_err(|_| NetworkError::State)?
                .register_lifecycle(command, now)
                .map_err(|_| NetworkError::Ordering)?;
            Ok(NodeResponse::LifecycleStaged { digest })
        }
        NodeRequest::ReadLifecycleFinality { command } => {
            require_role(principal, PeerRole::Coordinator)?;
            let store = runtime.store.lock().map_err(|_| NetworkError::State)?;
            let receipt = store
                .lifecycle_entry(command)
                .map_err(|_| NetworkError::Ordering)?
                .finality
                .clone();
            Ok(NodeResponse::LifecycleFinality { receipt })
        }
        NodeRequest::ApplyLifecycle { certificate } => {
            require_role(principal, PeerRole::Settlement)?;
            let _guard = runtime
                .execute_lock
                .lock()
                .map_err(|_| NetworkError::State)?;
            let mut store = runtime.store.lock().map_err(|_| NetworkError::State)?;
            // Restrict this method to a locally owner-validated control. A
            // regular order certificate must still execute actual matching.
            if !store
                .state
                .lifecycle
                .contains_key(&certificate.commitment.hex())
            {
                return Err(NetworkError::Ordering);
            }
            store
                .accept_order_certificate(
                    &certificate,
                    runtime.ordering_policy,
                    &runtime.ordering_keys,
                    now,
                )
                .map_err(|_| NetworkError::Ordering)?;
            let entry = store
                .lifecycle_entry(certificate.commitment.0)
                .map_err(|_| NetworkError::Ordering)?;
            let share = store
                .lifecycle_share(certificate.commitment.0)
                .map_err(|_| NetworkError::Release)?;
            let release = NodeCapabilityRelease::sign_context(
                store.state.party,
                entry.command.target,
                certificate.commitment.0,
                certificate.digest(),
                share,
                &runtime.receipt_signing_key,
            )?;
            Ok(NodeResponse::Released {
                release: Box::new(release),
            })
        }
        NodeRequest::Status => {
            if !matches!(principal.role, PeerRole::Coordinator | PeerRole::Operator) {
                return Err(NetworkError::Unauthorized);
            }
            let status = runtime
                .store
                .lock()
                .map_err(|_| NetworkError::State)?
                .status()
                .map_err(|_| NetworkError::State)?;
            Ok(NodeResponse::Status { status })
        }
        NodeRequest::Health => Ok(NodeResponse::Healthy {
            party: runtime
                .store
                .lock()
                .map_err(|_| NetworkError::State)?
                .state
                .party,
        }),
    }
}

pub(super) fn require_role(principal: &Principal, expected: PeerRole) -> Result<(), NetworkError> {
    if principal.role == expected {
        Ok(())
    } else {
        Err(NetworkError::Unauthorized)
    }
}

pub(super) fn encode_record<T: Serialize, const N: usize>(
    magic: &[u8; 8],
    message: &T,
) -> Result<Vec<u8>, NetworkError> {
    let payload = serde_json::to_vec(message).map_err(|_| NetworkError::Protocol)?;
    if N <= RECORD_HEADER_BYTES || payload.len() > N - RECORD_HEADER_BYTES {
        return Err(NetworkError::RecordSize);
    }
    let mut record = vec![0_u8; N];
    record[..8].copy_from_slice(magic);
    record[8..10].copy_from_slice(&RECORD_VERSION.to_be_bytes());
    record[10..14].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    record[14..46].copy_from_slice(&Sha256::digest(&payload));
    record[46..46 + payload.len()].copy_from_slice(&payload);
    rand::rngs::OsRng.fill_bytes(&mut record[46 + payload.len()..]);
    Ok(record)
}

pub(super) fn decode_record<T: DeserializeOwned>(
    magic: &[u8; 8],
    record: &[u8],
) -> Result<T, NetworkError> {
    if record.len() < RECORD_HEADER_BYTES
        || &record[..8] != magic
        || u16::from_be_bytes(
            record[8..10]
                .try_into()
                .map_err(|_| NetworkError::Protocol)?,
        ) != RECORD_VERSION
    {
        return Err(NetworkError::Protocol);
    }
    let length = u32::from_be_bytes(
        record[10..14]
            .try_into()
            .map_err(|_| NetworkError::Protocol)?,
    ) as usize;
    let end = RECORD_HEADER_BYTES
        .checked_add(length)
        .filter(|end| *end <= record.len())
        .ok_or(NetworkError::RecordSize)?;
    let payload = &record[RECORD_HEADER_BYTES..end];
    if &record[14..46] != Sha256::digest(payload).as_slice() {
        return Err(NetworkError::Protocol);
    }
    serde_json::from_slice(payload).map_err(|_| NetworkError::Protocol)
}

pub(crate) fn load_owner_private_key(path: &Path) -> Result<PKey<Private>, NetworkError> {
    let symlink = fs::symlink_metadata(path)?;
    if symlink.file_type().is_symlink() {
        return Err(NetworkError::UnsafeKey);
    }
    let metadata = fs::metadata(path)?;
    if !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_TLS_KEY_BYTES
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(NetworkError::UnsafeKey);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(path)?
        .take(MAX_TLS_KEY_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_TLS_KEY_BYTES {
        return Err(NetworkError::UnsafeKey);
    }
    PKey::private_key_from_pem(&bytes)
        .or_else(|_| PKey::private_key_from_der(&bytes))
        .map_err(|_| NetworkError::UnsafeKey)
}

/// Load a raw 32-byte encryption key through the same owner-only file gate
/// used for TLS keys. The bytes are never formatted or returned by an API.
pub fn load_secret_32(path: impl AsRef<Path>) -> Result<Digest32, NetworkError> {
    load_secret_array(path)
}

/// Restore both independently provisioned application signing seeds. Legacy
/// 32-byte files fail closed and are never regenerated by this loader.
pub fn load_application_signing_seed(path: impl AsRef<Path>) -> Result<[u8; 64], NetworkError> {
    load_secret_array(path)
}

/// Load the independently random X25519 and ML-KEM seed components.
pub fn load_hybrid_kem_seed(path: impl AsRef<Path>) -> Result<[u8; 96], NetworkError> {
    load_secret_array(path)
}

pub(super) fn load_secret_array<const N: usize>(
    path: impl AsRef<Path>,
) -> Result<[u8; N], NetworkError> {
    let path = path.as_ref();
    let symlink = fs::symlink_metadata(path)?;
    if symlink.file_type().is_symlink() {
        return Err(NetworkError::UnsafeKey);
    }
    let metadata = fs::metadata(path)?;
    if !metadata.is_file()
        || metadata.len() != N as u64
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(NetworkError::UnsafeKey);
    }
    let mut secret = [0_u8; N];
    File::open(path)?.read_exact(&mut secret)?;
    Ok(secret)
}

pub(super) fn unix_seconds() -> Result<u64, NetworkError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| NetworkError::Clock)
}
