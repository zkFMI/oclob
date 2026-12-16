//! Participant-edge sharing for OCLOB orders.
//!
//! A corporate participant creates degree-two Shamir shares before any OCLOB
//! coordinator receives the order. Each MPC node receives exactly one share,
//! encrypted to that node. Pedersen VSS commitments let every node reject an
//! inconsistent share without exposing the small price, quantity or side.

#![forbid(unsafe_code)]

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use oclob_core::application_crypto::{Signature, Signer, SigningKey, VerifyingKey};
use oclob_core::{Digest32, OrderCommitment, SecretOrder, TimeInForce};
use openssl::symm::{Cipher, Crypter, Mode};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use thiserror::Error;
use zeroize::Zeroizing;
use zkfmi_crypto::hybrid::kem::{HybridKemEncapsulator, HybridKemKey};
use zkfmi_crypto::suite::{Suite, SuiteId, ML_KEM_768_EK_BYTES};
use zkfmi_crypto::traits::{KemDecapsulator, KemEncapsulator};
use zkfmi_zk::pedersen::Pedersen;
use zkpi::handles::Handle;
use zkpi_defmi_sdk::admission::ReservationAdmission;
use zkpi_defmi_sdk::application::oclob_manifest_v1;
use zkpi_defmi_sdk::reservation::ReservationPermit;

pub const MPC_PARTIES: usize = 7;
pub const MAX_CORRUPT_PARTIES: usize = 2;
pub const MATCH_FIELD_COUNT: usize = 6;
pub const SETTLEMENT_FIELD_COUNT: usize = 2;
pub const VSS_COEFFICIENTS: usize = MAX_CORRUPT_PARTIES + 1;
pub const SEALED_SHARE_CLEAR_BYTES: usize = 64 * 1_024;
pub const SETTLEMENT_KEY_THRESHOLD: usize = MAX_CORRUPT_PARTIES + 1;
pub const SETTLEMENT_KEY_COEFFICIENTS: usize = SETTLEMENT_KEY_THRESHOLD;
pub const SEALED_CAPABILITY_KEY_SHARE_CLEAR_BYTES: usize = 32 * 1_024;
pub const SEALED_SETTLEMENT_CAPABILITY_CLEAR_BYTES: usize = 64 * 1_024;

const MANIFEST_DOMAIN: &[u8] = b"OCLOB:EDGE-MANIFEST:v2";
const MANIFEST_SIGNATURE_DOMAIN: &[u8] = b"OCLOB:EDGE-MANIFEST-SIGNATURE:v2";
const SHARE_SIGNATURE_DOMAIN: &[u8] = b"OCLOB:EDGE-SHARE-SIGNATURE:v2";
const SHARE_ENVELOPE_DOMAIN: &[u8] = b"OCLOB:EDGE-SHARE-ENVELOPE:v2";
const SHARE_CLEAR_DOMAIN: &[u8] = b"OCLOB:EDGE-SHARE-CLEAR:v2";
const SETTLEMENT_CAPABILITY_COMMITMENT_DOMAIN: &[u8] = b"OCLOB:SETTLEMENT-CAPABILITY-COMMITMENT:v2";
const SETTLEMENT_CAPABILITY_SIGNATURE_DOMAIN: &[u8] = b"OCLOB:SETTLEMENT-CAPABILITY-SIGNATURE:v2";
const CAPABILITY_KEY_SHARE_SIGNATURE_DOMAIN: &[u8] = b"OCLOB:CAPABILITY-KEY-SHARE-SIGNATURE:v2";
const CAPABILITY_KEY_SHARE_DIGEST_DOMAIN: &[u8] = b"OCLOB:CAPABILITY-KEY-SHARE-DIGEST:v2";
const CAPABILITY_KEY_SHARE_ENVELOPE_DOMAIN: &[u8] = b"OCLOB:CAPABILITY-KEY-SHARE-ENVELOPE:v2";
const CAPABILITY_KEY_SHARE_CLEAR_DOMAIN: &[u8] = b"OCLOB:CAPABILITY-KEY-SHARE-CLEAR:v2";
const SETTLEMENT_CAPABILITY_ENVELOPE_DOMAIN: &[u8] = b"OCLOB:THRESHOLD-SETTLEMENT-CAPABILITY:v2";
const SETTLEMENT_CAPABILITY_CLEAR_DOMAIN: &[u8] = b"OCLOB:SETTLEMENT-CAPABILITY-CLEAR:v2";
const PREAUTHORIZED_SETTLEMENT_DOMAIN: &[u8] = b"OCLOB:PREAUTHORIZED-SETTLEMENT:v2";
const RESERVATION_AUTHORITY_CLEAR_DOMAIN: &[u8] = b"OCLOB:RESERVATION-AUTHORITY:v3";
const SETTLEMENT_KEY_DIGEST_DOMAIN: &[u8] = b"OCLOB:SETTLEMENT-KEY-DIGEST:v2";
const SETTLEMENT_KEY_SHARE_COMMIT_DOMAIN: &[u8] = b"OCLOB:SETTLEMENT-KEY-SHARE-COMMIT:v2";
const VERSION: u16 = 8;

mod bundle;
mod capability;
mod crypto;
#[cfg(test)]
mod tests;
mod types;

use bundle::verify_admission_binding;
pub use bundle::EdgeOrderBundle;
pub use capability::{
    CapabilityKeyShare, ClaimAuthorizationEndpoint, SealedCapabilityKeyShare,
    SealedReservationAuthority, SealedSettlementCapability, SettlementCapabilityKey,
    VerifiedReservationAuthority, VerifiedSettlementCapability,
};
use capability::{ReservationAuthorityClear, SettlementCapabilityClear};
use crypto::{
    canonical_scalar, capability_key_share_envelope_aad, decode_capability_key_share_clear,
    decode_fixed_clear, decode_settlement_clear, decrypt, derive_capability_key_share_envelope_key,
    derive_envelope_key, encrypt, envelope_aad, evaluate, manifest_signature_body, order_values,
    preauthorized_settlement_commitment, random_nonzero_salt, random_nonzero_scalar,
    scalar_le_bytes_to_decimal, seal_capability_key_share, seal_settlement_clear, seal_share,
    settlement_capability_signature_body, settlement_envelope_aad, settlement_key_digest,
    settlement_key_share_commitment, verify_constant_terms, vss_key,
};
pub use crypto::{
    reconstruct_settlement_capability_key, settlement_capability_commitment,
    verify_settlement_key_share_consistency,
};
pub use types::{
    EdgeOrderManifest, NodeDecryptionKey, NodeEncryptionKey, PartyOrderShare, SealedPartyShare,
};

#[derive(Debug, Error)]
pub enum EdgeError {
    #[error("edge-order input is invalid")]
    Input,
    #[error("edge-order public manifest is invalid")]
    Manifest,
    #[error("edge-order signature is invalid")]
    Signature,
    #[error("party share is invalid")]
    Share,
    #[error("party share fails Pedersen VSS verification")]
    Vss,
    #[error("sealed party-share envelope is invalid")]
    Envelope,
    #[error("settlement capability is invalid or not bound to the MPC shares")]
    Capability,
    #[error("settlement capability-key share is invalid")]
    CapabilityKeyShare,
    #[error("at least three distinct valid capability-key shares are required")]
    CapabilityKeyThreshold,
    #[error("DeFMI reservation permit is invalid or not bound to the MPC shares")]
    ReservationPermit,
    #[error("edge-order wire failure: {0}")]
    Wire(String),
    #[error("edge-order cryptography failure: {0}")]
    Crypto(String),
}
