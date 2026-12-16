use super::*;

#[derive(Clone)]
pub struct ClientTlsConfig {
    pub(crate) connector: Arc<SslConnector>,
}

pub fn server_tls_context(
    certificate: impl AsRef<Path>,
    private_key: impl AsRef<Path>,
    ca: impl AsRef<Path>,
) -> Result<ServerTlsConfig, NetworkError> {
    let private_key = load_owner_private_key(private_key.as_ref())?;
    let mut builder = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server())?;
    zkfmi_crypto::tls::require_pqc_transport(
        &mut builder,
        SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
    )?;
    builder.set_certificate_chain_file(certificate)?;
    builder.set_private_key(&private_key)?;
    builder.set_ca_file(ca)?;

    builder.check_private_key()?;
    Ok(ServerTlsConfig {
        acceptor: Arc::new(builder.build()),
    })
}

pub fn client_tls_context(
    certificate: impl AsRef<Path>,
    private_key: impl AsRef<Path>,
    ca: impl AsRef<Path>,
) -> Result<ClientTlsConfig, NetworkError> {
    let private_key = load_owner_private_key(private_key.as_ref())?;
    let mut builder = SslConnector::builder(SslMethod::tls_client())?;
    zkfmi_crypto::tls::require_pqc_transport(&mut builder, SslVerifyMode::PEER)?;
    builder.set_certificate_chain_file(certificate)?;
    builder.set_private_key(&private_key)?;
    builder.set_ca_file(ca)?;

    builder.check_private_key()?;
    Ok(ClientTlsConfig {
        connector: Arc::new(builder.build()),
    })
}

pub fn certificate_fingerprint(der: &[u8]) -> Digest32 {
    Sha256::digest(der).into()
}

pub(super) struct NodeRuntime {
    pub(super) store: Arc<Mutex<NodeShareStore>>,
    pub(super) receipt_signing_key: SigningKey,
    pub(super) ordering_policy: CommitteePolicy,
    pub(super) ordering_keys: BTreeMap<u16, VerifyingKey>,
    pub(super) executor: Option<Mutex<PartyExecutor>>,
    pub(super) execute_lock: Mutex<()>,
}

pub struct NodeRpcServer {
    pub(super) address: SocketAddr,
    pub(super) stop: Arc<AtomicBool>,
    pub(super) handle: Option<JoinHandle<()>>,
    pub(super) native_finality: crate::native_finality::NativeFinalityHandle,
}

impl NodeRpcServer {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        address: SocketAddr,
        tls: ServerTlsConfig,
        principals: Vec<Principal>,
        store: NodeShareStore,
        receipt_signing_key: SigningKey,
        ordering_policy: CommitteePolicy,
        ordering_keys: BTreeMap<u16, VerifyingKey>,
        executor: Option<PartyExecutor>,
        max_connections: usize,
        timeout: Duration,
        minimum_response_time: Duration,
    ) -> Result<Self, NetworkError> {
        ordering_policy
            .validate()
            .map_err(|_| NetworkError::Configuration)?;
        let mut store = store;
        if let Some(executor) = executor.as_ref() {
            store
                .bind_private_state_root(executor.private_state_root())
                .map_err(|_| NetworkError::Configuration)?;
        }
        let party = store.status().map_err(|_| NetworkError::State)?.party;
        let node_id = party.checked_add(1).ok_or(NetworkError::Configuration)?;
        if max_connections == 0
            || max_connections > 1_024
            || timeout.is_zero()
            || timeout > Duration::from_secs(600)
            || minimum_response_time > Duration::from_secs(5)
            || ordering_keys.len() != ordering_policy.nodes
            || (1..=ordering_policy.nodes).any(|id| !ordering_keys.contains_key(&(id as u16)))
            || ordering_keys.get(&node_id) != Some(&receipt_signing_key.verifying_key())
        {
            return Err(NetworkError::Configuration);
        }
        for record in store.state.records.values() {
            if let Some(receipt) = &record.admission_receipt {
                let capability = record
                    .sealed_capability_key_share
                    .as_ref()
                    .ok_or(NetworkError::State)?;
                receipt.verify(
                    &record.manifest,
                    party,
                    record.sealed.wire_digest(),
                    capability.wire_digest(),
                    &receipt_signing_key.verifying_key(),
                )?;
                if receipt.generation > store.state.generation {
                    return Err(NetworkError::State);
                }
            }
        }
        if store.state.completed_rounds.values().any(|receipt| {
            receipt.signer != receipt_signing_key.verifying_key().to_bytes()
                || !receipt.verify_stored_signature()
        }) {
            return Err(NetworkError::State);
        }
        for (round, finalization) in &store.state.finalized_private_rounds {
            let execution = store
                .state
                .completed_rounds
                .get(round)
                .ok_or(NetworkError::State)?;
            let receipt = finalization
                .private_state_receipt
                .as_ref()
                .ok_or(NetworkError::State)?;
            receipt.verify(
                execution,
                &PrivateStateFinality {
                    round_id: execution.round_id,
                    public_output_sha256: finalization.public_output_sha256,
                    transition_digest: finalization.transition_digest,
                    canonical_receipt_digest: finalization.canonical_receipt_digest,
                    canonical_height: finalization.canonical_height,
                },
                party,
                &receipt_signing_key.verifying_key(),
            )?;
        }
        let mut approved = BTreeMap::new();
        for principal in principals {
            principal.validate()?;
            if approved
                .insert(principal.certificate_sha256, principal)
                .is_some()
            {
                return Err(NetworkError::Configuration);
            }
        }
        if approved.is_empty() {
            return Err(NetworkError::Configuration);
        }
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let active = Arc::new(AtomicUsize::new(0));
        let store = Arc::new(Mutex::new(store));
        let native_finality = crate::native_finality::NativeFinalityHandle::new(Arc::clone(&store));
        let runtime = Arc::new(NodeRuntime {
            store,
            receipt_signing_key,
            ordering_policy,
            ordering_keys,
            executor: executor.map(Mutex::new),
            execute_lock: Mutex::new(()),
        });
        let principals = Arc::new(approved);
        let handle = thread::Builder::new()
            .name("oclob-node-listener".into())
            .spawn(move || {
                while !thread_stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if active.fetch_add(1, Ordering::AcqRel) >= max_connections {
                                active.fetch_sub(1, Ordering::AcqRel);
                                drop(stream);
                                continue;
                            }
                            let active = active.clone();
                            let tls = tls.clone();
                            let principals = principals.clone();
                            let runtime = runtime.clone();
                            let _ = thread::Builder::new()
                                .name("oclob-node-connection".into())
                                .spawn(move || {
                                    serve_connection(
                                        stream,
                                        tls,
                                        principals,
                                        runtime,
                                        timeout,
                                        minimum_response_time,
                                    );
                                    active.fetch_sub(1, Ordering::AcqRel);
                                });
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => thread::sleep(Duration::from_millis(25)),
                    }
                }
            })?;
        Ok(Self {
            address,
            stop,
            handle: Some(handle),
            native_finality,
        })
    }

    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn native_finality_handle(&self) -> crate::native_finality::NativeFinalityHandle {
        self.native_finality.clone()
    }
}

impl Drop for NodeRpcServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.address);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}
