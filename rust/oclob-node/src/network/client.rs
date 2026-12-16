use super::*;

#[derive(Clone, Debug)]
pub struct NodeEndpoint {
    pub party: u16,
    pub host: String,
    pub port: u16,
    pub server_name: String,
    pub certificate_sha256: Digest32,
    pub receipt_verifying_key: Digest32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ClusterNodePublic {
    pub party: u16,
    pub host: String,
    pub rpc_port: u16,
    pub proof_port: u16,
    pub server_name: String,
    pub tls_certificate_sha256: Digest32,
    pub share_encryption_key: oclob_edge::NodeEncryptionKey,
    pub receipt_verifying_key: Digest32,
}

impl ClusterNodePublic {
    pub fn endpoint(&self) -> NodeEndpoint {
        NodeEndpoint {
            party: self.party,
            host: self.host.clone(),
            port: self.rpc_port,
            server_name: self.server_name.clone(),
            certificate_sha256: self.tls_certificate_sha256,
            receipt_verifying_key: self.receipt_verifying_key,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterPublicConfig {
    pub version: u16,
    /// Operator-selected policy for this exact fresh deployment.  It is public
    /// configuration, not a peer-negotiated capability.
    pub deployment_crypto_policy: zkfmi_crypto::mode::DeploymentCryptoPolicy,
    pub market_id: String,
    pub program: String,
    pub settlement_release_threshold: usize,
    pub nodes: Vec<ClusterNodePublic>,
}

impl ClusterPublicConfig {
    pub fn validate(&self) -> Result<(), NetworkError> {
        if self.version != 6
            || self.deployment_crypto_policy.validate().is_err()
            || self.market_id.is_empty()
            || self.market_id.len() > 64
            || self.program.is_empty()
            || self.settlement_release_threshold != oclob_edge::SETTLEMENT_KEY_THRESHOLD
            || self.nodes.len() != oclob_edge::MPC_PARTIES
        {
            return Err(NetworkError::Configuration);
        }
        for (party, node) in self.nodes.iter().enumerate() {
            if usize::from(node.party) != party
                || node.host.is_empty()
                || node.rpc_port == 0
                || node.proof_port == 0
                || node.server_name.is_empty()
                || node.tls_certificate_sha256 == [0; 32]
                || !node.share_encryption_key.valid_encoding()
                || VerifyingKey::from_bytes(&node.receipt_verifying_key).is_err()
            {
                return Err(NetworkError::Configuration);
            }
        }
        let unique_keys = self
            .nodes
            .iter()
            .map(|node| node.receipt_verifying_key)
            .collect::<std::collections::BTreeSet<_>>();
        if unique_keys.len() != self.nodes.len() {
            return Err(NetworkError::Configuration);
        }
        Ok(())
    }

    /// Ordering node identifiers are 1..=7, whereas MP-SPDZ party identifiers
    /// are 0..=6. The already pinned node receipt key signs ordering votes over
    /// a separate domain-separated statement.
    pub fn ordering_verifying_keys(&self) -> Result<BTreeMap<u16, VerifyingKey>, NetworkError> {
        self.validate()?;
        self.nodes
            .iter()
            .map(|node| {
                let node_id = node
                    .party
                    .checked_add(1)
                    .ok_or(NetworkError::Configuration)?;
                let key = VerifyingKey::from_bytes(&node.receipt_verifying_key)
                    .map_err(|_| NetworkError::Configuration)?;
                Ok((node_id, key))
            })
            .collect()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ClientIdentityConfig {
    pub version: u16,
    pub tls_certificate: PathBuf,
    pub tls_private_key: PathBuf,
    pub tls_ca: PathBuf,
    pub application_signing_key: PathBuf,
}

impl ClientIdentityConfig {
    pub fn validate(&self) -> Result<(), NetworkError> {
        if self.version != 2
            || self.tls_certificate.as_os_str().is_empty()
            || self.tls_private_key.as_os_str().is_empty()
            || self.tls_ca.as_os_str().is_empty()
            || self.application_signing_key.as_os_str().is_empty()
        {
            return Err(NetworkError::Configuration);
        }
        Ok(())
    }
}

pub struct NodeRpcClient {
    pub(super) endpoint: NodeEndpoint,
    pub(super) tls: ClientTlsConfig,
    pub(super) timeout: Duration,
}

impl NodeRpcClient {
    pub fn lifecycle_finality(
        &self,
        command: Digest32,
    ) -> Result<Option<crate::native_lifecycle::LifecycleFinality>, NetworkError> {
        match self.call(NodeRequest::ReadLifecycleFinality { command })? {
            NodeResponse::LifecycleFinality { receipt }
                if receipt.as_ref().is_none_or(|r| r.command == command) =>
            {
                Ok(receipt)
            }
            NodeResponse::Rejected { code } => Err(NetworkError::Remote(code)),
            _ => Err(NetworkError::Protocol),
        }
    }

    pub fn stage_lifecycle(
        &self,
        command: crate::native_lifecycle::LifecycleCommand,
    ) -> Result<(), NetworkError> {
        let expected = command.digest().map_err(|_| NetworkError::Protocol)?;
        match self.call(NodeRequest::StageLifecycle { command })? {
            NodeResponse::LifecycleStaged { digest } if digest == expected => Ok(()),
            NodeResponse::Rejected { code } => Err(NetworkError::Remote(code)),
            _ => Err(NetworkError::Protocol),
        }
    }

    pub fn apply_lifecycle(
        &self,
        manifest: &EdgeOrderManifest,
        certificate: OrderCertificate,
    ) -> Result<NodeCapabilityRelease, NetworkError> {
        let context = certificate.commitment.0;
        let output = certificate.digest();
        match self.call(NodeRequest::ApplyLifecycle { certificate })? {
            NodeResponse::Released { release } => {
                release.verify_context(
                    manifest,
                    context,
                    output,
                    self.endpoint.party,
                    &VerifyingKey::from_bytes(&self.endpoint.receipt_verifying_key)
                        .map_err(|_| NetworkError::Protocol)?,
                    manifest.retention_deadline,
                )?;
                Ok(*release)
            }
            NodeResponse::Rejected { code } => Err(NetworkError::Remote(code)),
            _ => Err(NetworkError::Protocol),
        }
    }

    pub fn new(
        endpoint: NodeEndpoint,
        tls: ClientTlsConfig,
        timeout: Duration,
    ) -> Result<Self, NetworkError> {
        if usize::from(endpoint.party) >= oclob_edge::MPC_PARTIES
            || endpoint.host.is_empty()
            || endpoint.port == 0
            || endpoint.server_name.is_empty()
            || endpoint.certificate_sha256 == [0; 32]
            || VerifyingKey::from_bytes(&endpoint.receipt_verifying_key).is_err()
            || timeout.is_zero()
            || timeout > Duration::from_secs(600)
        {
            return Err(NetworkError::Configuration);
        }
        Ok(Self {
            endpoint,
            tls,
            timeout,
        })
    }

    pub fn ingest(
        &self,
        manifest: EdgeOrderManifest,
        sealed: SealedPartyShare,
        sealed_capability_key_share: SealedCapabilityKeyShare,
    ) -> Result<NodeAdmissionReceipt, NetworkError> {
        let expected_manifest = manifest.clone();
        let expected_order_share_digest = sealed.wire_digest();
        let expected_capability_key_share_digest = sealed_capability_key_share.wire_digest();
        match self.call(NodeRequest::Ingest {
            manifest: Box::new(manifest),
            sealed,
            sealed_capability_key_share,
        })? {
            NodeResponse::Ingested { receipt } if receipt.party == self.endpoint.party => {
                receipt.verify(
                    &expected_manifest,
                    self.endpoint.party,
                    expected_order_share_digest,
                    expected_capability_key_share_digest,
                    &VerifyingKey::from_bytes(&self.endpoint.receipt_verifying_key)
                        .map_err(|_| NetworkError::Protocol)?,
                )?;
                Ok(*receipt)
            }
            NodeResponse::Rejected { code } => Err(NetworkError::Remote(code)),
            _ => Err(NetworkError::Protocol),
        }
    }

    pub fn execute(&self, plan: RoundPlan) -> Result<NodeExecutionReceipt, NetworkError> {
        match self.call(NodeRequest::Execute { plan })? {
            NodeResponse::Executed { receipt } if receipt.party == self.endpoint.party => {
                Ok(*receipt)
            }
            NodeResponse::Rejected { code } => Err(NetworkError::Remote(code)),
            _ => Err(NetworkError::Protocol),
        }
    }

    pub fn release_capability_key_share(
        &self,
        manifest: &EdgeOrderManifest,
        plan: RoundPlan,
        order_commitment: OrderCommitment,
        expected_output: Digest32,
        now: u64,
    ) -> Result<NodeCapabilityRelease, NetworkError> {
        match self.call(NodeRequest::Release {
            plan: Box::new(plan.clone()),
            order_commitment,
        })? {
            NodeResponse::Released { release } if release.party == self.endpoint.party => {
                release.verify(
                    manifest,
                    &plan,
                    expected_output,
                    self.endpoint.party,
                    &VerifyingKey::from_bytes(&self.endpoint.receipt_verifying_key)
                        .map_err(|_| NetworkError::Protocol)?,
                    now,
                )?;
                Ok(*release)
            }
            NodeResponse::Rejected { code } => Err(NetworkError::Remote(code)),
            _ => Err(NetworkError::Protocol),
        }
    }

    pub fn finalize_private_state(
        &self,
        plan: RoundPlan,
        finality: PrivateStateFinality,
        execution: &NodeExecutionReceipt,
    ) -> Result<NodePrivateStateReceipt, NetworkError> {
        match self.call(NodeRequest::FinalizePrivateState {
            plan: Box::new(plan),
            finality: finality.clone(),
        })? {
            NodeResponse::PrivateStateFinalized { receipt }
                if receipt.party == self.endpoint.party =>
            {
                receipt.verify(
                    execution,
                    &finality,
                    self.endpoint.party,
                    &VerifyingKey::from_bytes(&self.endpoint.receipt_verifying_key)
                        .map_err(|_| NetworkError::Protocol)?,
                )?;
                Ok(*receipt)
            }
            NodeResponse::Rejected { code } => Err(NetworkError::Remote(code)),
            _ => Err(NetworkError::Protocol),
        }
    }

    pub fn vote(
        &self,
        market_id: &str,
        sequence: u64,
        commitment: OrderCommitment,
        previous_certificate: Digest32,
        expires_at: u64,
    ) -> Result<OrderVote, NetworkError> {
        let expected = vote_digest(
            market_id,
            sequence,
            commitment,
            previous_certificate,
            expires_at,
        );
        match self.call(NodeRequest::Vote {
            market_id: market_id.to_owned(),
            sequence,
            commitment,
            previous_certificate,
            expires_at,
        })? {
            NodeResponse::Voted { vote }
                if vote.node_id == self.endpoint.party.saturating_add(1)
                    && vote.statement_digest == expected =>
            {
                let signature = Signature::try_from(vote.signature.as_slice())
                    .map_err(|_| NetworkError::Protocol)?;
                VerifyingKey::from_bytes(&self.endpoint.receipt_verifying_key)
                    .map_err(|_| NetworkError::Protocol)?
                    .verify_strict(&expected, &signature)
                    .map_err(|_| NetworkError::Protocol)?;
                Ok(vote)
            }
            NodeResponse::Rejected { code } => Err(NetworkError::Remote(code)),
            _ => Err(NetworkError::Protocol),
        }
    }

    pub fn status(&self) -> Result<NodeStoreStatus, NetworkError> {
        match self.call(NodeRequest::Status)? {
            NodeResponse::Status { status } if status.party == self.endpoint.party => Ok(status),
            NodeResponse::Rejected { code } => Err(NetworkError::Remote(code)),
            _ => Err(NetworkError::Protocol),
        }
    }

    /// Authenticated liveness only; corporate peers do not receive book counts,
    /// generations, ordering activity or state digests from this endpoint.
    pub fn health(&self) -> Result<(), NetworkError> {
        match self.call(NodeRequest::Health)? {
            NodeResponse::Healthy { party } if party == self.endpoint.party => Ok(()),
            NodeResponse::Rejected { code } => Err(NetworkError::Remote(code)),
            _ => Err(NetworkError::Protocol),
        }
    }

    pub(super) fn call(&self, request: NodeRequest) -> Result<NodeResponse, NetworkError> {
        let tcp = TcpStream::connect((self.endpoint.host.as_str(), self.endpoint.port))?;
        tcp.set_read_timeout(Some(self.timeout))?;
        tcp.set_write_timeout(Some(self.timeout))?;
        let mut stream = self
            .tls
            .connector
            .connect(&self.endpoint.server_name, tcp)
            .map_err(|_| NetworkError::TlsHandshake)?;
        let certificate = stream
            .ssl()
            .peer_certificate()
            .ok_or(NetworkError::TlsPeer)?;
        if certificate_fingerprint(&certificate.to_der()?) != self.endpoint.certificate_sha256 {
            return Err(NetworkError::TlsPeer);
        }
        let record = encode_record::<_, REQUEST_RECORD_BYTES>(REQUEST_MAGIC, &request)?;
        stream.write_all(&record)?;
        stream.flush()?;
        let mut response = vec![0_u8; RESPONSE_RECORD_BYTES];
        stream.read_exact(&mut response)?;
        decode_record(RESPONSE_MAGIC, &response)
    }
}
