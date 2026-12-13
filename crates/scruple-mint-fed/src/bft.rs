//! Post-Quantum Guardian BFT consensus primitives (NIST FIPS-204 ML-DSA-65),
//! deterministic clamped consensus clock (`epoch_timestamp`), and the `StarkVerifier` trait.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use scruple_cash_core::crypto::{
    epoch_attestation_digest, DOMAIN_EPOCH_ATTEST, MLDSA65_BFT_CONTEXT,
};
use scruple_cash_core::{
    validate_bft_quorum_numbers, GuardianDescriptor, GuardianSignature, Hash32,
    MAX_STARK_PROOF_BYTES,
};

use crate::error::{FedError, FedResult};

/// ML-DSA-65 public key size in bytes (NIST FIPS-204).
pub const MLDSA65_PK_LEN: usize = ml_dsa_65::PK_LEN;
/// ML-DSA-65 secret key size in bytes (NIST FIPS-204).
pub const MLDSA65_SK_LEN: usize = ml_dsa_65::SK_LEN;
/// ML-DSA-65 signature size in bytes (NIST FIPS-204).
pub const MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;

/// Default maximum forward clock step per BFT epoch (prevents <= f Byzantine guardians from
/// jumping locktimes far ahead).
pub const DEFAULT_MAX_CLOCK_STEP_SECS: u64 = 300;

/// NIST FIPS-204 ML-DSA-65 keypair for a federation guardian's BFT consensus & root attestations.
#[derive(Clone)]
pub struct GuardianBftKeypair {
    pub guardian_id: u8,
    pub public_key: [u8; MLDSA65_PK_LEN],
    secret_key: Zeroizing<[u8; MLDSA65_SK_LEN]>,
}

impl std::fmt::Debug for GuardianBftKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardianBftKeypair")
            .field("guardian_id", &self.guardian_id)
            .field("pk_prefix", &hex::encode(&self.public_key[..8]))
            .finish()
    }
}

impl GuardianBftKeypair {
    /// Generate a fresh ML-DSA-65 keypair using OS entropy.
    pub fn generate(guardian_id: u8) -> FedResult<Self> {
        let (pk, sk) = ml_dsa_65::KG::try_keygen()
            .map_err(|e| FedError::Quorum(format!("ML-DSA-65 keygen failed: {e}")))?;
        Ok(Self {
            guardian_id,
            public_key: pk.into_bytes(),
            secret_key: Zeroizing::new(sk.into_bytes()),
        })
    }

    /// Deterministically derive an ML-DSA-65 keypair from a 32-byte seed.
    pub fn from_seed(guardian_id: u8, seed: &[u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        Self {
            guardian_id,
            public_key: pk.into_bytes(),
            secret_key: Zeroizing::new(sk.into_bytes()),
        }
    }

    /// Reconstruct from raw serialized FIPS-204 public & secret key bytes.
    pub fn from_bytes(guardian_id: u8, pk_bytes: &[u8], sk_bytes: &[u8]) -> FedResult<Self> {
        let pk_arr: [u8; MLDSA65_PK_LEN] = pk_bytes
            .try_into()
            .map_err(|_| FedError::Quorum("invalid ML-DSA-65 public key length".into()))?;
        let sk_arr: [u8; MLDSA65_SK_LEN] = sk_bytes
            .try_into()
            .map_err(|_| FedError::Quorum("invalid ML-DSA-65 secret key length".into()))?;
        // Validate deserialization eagerly.
        let _ = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
            .map_err(|e| FedError::Quorum(format!("invalid ML-DSA-65 public key: {e}")))?;
        let _ = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|e| FedError::Quorum(format!("invalid ML-DSA-65 private key: {e}")))?;
        Ok(Self {
            guardian_id,
            public_key: pk_arr,
            secret_key: Zeroizing::new(sk_arr),
        })
    }

    /// Sign an arbitrary message using NIST FIPS-204 ML-DSA-65 with `MLDSA65_BFT_CONTEXT`.
    pub fn sign(&self, message: &[u8]) -> FedResult<GuardianSignature> {
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(*self.secret_key)
            .map_err(|e| FedError::Quorum(format!("ML-DSA-65 sk decode failed: {e}")))?;
        let sig = sk
            .try_sign(message, MLDSA65_BFT_CONTEXT)
            .map_err(|e| FedError::Quorum(format!("ML-DSA-65 signing failed: {e}")))?;
        Ok(GuardianSignature {
            guardian_id: self.guardian_id,
            signature: sig.to_vec(),
        })
    }
}

/// Verify a single NIST FIPS-204 ML-DSA-65 signature using a pre-parsed `PublicKey`.
fn verify_mldsa65_with_pk(pk: &ml_dsa_65::PublicKey, message: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(sig_arr) = <[u8; MLDSA65_SIG_LEN]>::try_from(sig_bytes) else {
        return false;
    };
    pk.verify(message, &sig_arr, MLDSA65_BFT_CONTEXT)
}

/// Verify a single NIST FIPS-204 ML-DSA-65 signature over `message`.
pub fn verify_mldsa65_signature(pk_bytes: &[u8], message: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(pk_arr) = <[u8; MLDSA65_PK_LEN]>::try_from(pk_bytes) else {
        return false;
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    verify_mldsa65_with_pk(&pk, message, sig_bytes)
}

/// Canonical epoch Merkle root attestation payload signed by `>= M` guardians.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochAttestation {
    pub federation_id: Hash32,
    pub epoch_id: u64,
    pub epoch_timestamp: u64,
    pub tree_id: u32,
    pub leaf_count: u32,
    pub anchor_root: Hash32,
}

impl EpochAttestation {
    /// Deterministic 32-byte digest committed by ML-DSA-65 guardian quorum signatures.
    pub fn digest(&self) -> Hash32 {
        epoch_attestation_digest(
            &self.federation_id,
            self.epoch_id,
            self.epoch_timestamp,
            self.tree_id,
            self.leaf_count,
            &self.anchor_root,
        )
    }
}

/// Guardian BFT quorum signer & verifier (`M-of-N` ML-DSA-65).
#[derive(Clone)]
pub struct GuardianQuorum {
    pub threshold: u8,
    pub guardians: BTreeMap<u8, GuardianDescriptor>,
    /// Pre-parsed FIPS-204 ML-DSA-65 public keys cached once at construction to avoid
    /// repeating 1,952-byte key unpacking on every vote/QC signature verification.
    parsed_pks: Arc<BTreeMap<u8, ml_dsa_65::PublicKey>>,
    local_signers: Vec<GuardianBftKeypair>,
    distributed_single_key: bool,
}

impl std::fmt::Debug for GuardianQuorum {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardianQuorum")
            .field("threshold", &self.threshold)
            .field("guardians", &self.guardians)
            .field("local_signers", &self.local_signers)
            .field("distributed_single_key", &self.distributed_single_key)
            .finish()
    }
}

impl GuardianQuorum {
    pub fn new(
        threshold: u8,
        descriptors: &[GuardianDescriptor],
        local_signers: Vec<GuardianBftKeypair>,
    ) -> FedResult<Self> {
        let n = u8::try_from(descriptors.len())
            .map_err(|_| FedError::Quorum("guardian count exceeds u8::MAX".into()))?;
        validate_bft_quorum_numbers(threshold, n).map_err(|e| FedError::Quorum(e.to_string()))?;
        let mut guardians = BTreeMap::new();
        let mut parsed_pks = BTreeMap::new();
        for g in descriptors {
            let pk_arr: [u8; MLDSA65_PK_LEN] =
                g.mldsa65_pk.as_slice().try_into().map_err(|_| {
                    FedError::Quorum(format!(
                    "guardian {} has invalid ML-DSA-65 pk length {} (expected {MLDSA65_PK_LEN})",
                    g.guardian_id,
                    g.mldsa65_pk.len()
                ))
                })?;
            if guardians.insert(g.guardian_id, g.clone()).is_some() {
                return Err(FedError::Quorum(format!(
                    "duplicate guardian_id {}",
                    g.guardian_id
                )));
            }
            if let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) {
                parsed_pks.insert(g.guardian_id, pk);
            }
        }
        for signer in &local_signers {
            let desc = guardians.get(&signer.guardian_id).ok_or_else(|| {
                FedError::Quorum(format!(
                    "local signer guardian_id {} not in federation descriptor set",
                    signer.guardian_id
                ))
            })?;
            if desc.mldsa65_pk.as_slice() != signer.public_key.as_slice() {
                return Err(FedError::Quorum(format!(
                    "local signer pubkey mismatch for guardian_id {}",
                    signer.guardian_id
                )));
            }
        }
        Ok(Self {
            threshold,
            guardians,
            parsed_pks: Arc::new(parsed_pks),
            local_signers,
            distributed_single_key: false,
        })
    }

    /// Construct a distributed single-key guardian quorum holding ONLY this server's single
    /// local ML-DSA-65 `GuardianBftKeypair` plus all `N` public `GuardianDescriptor`s.
    pub fn new_single_local(
        threshold: u8,
        descriptors: &[GuardianDescriptor],
        local_signer: GuardianBftKeypair,
    ) -> FedResult<Self> {
        let mut q = Self::new(threshold, descriptors, vec![local_signer])?;
        q.distributed_single_key = true;
        Ok(q)
    }

    /// Returns this server's local `guardian_id` (when constructed in single-key mode or when at
    /// least one local signer is present).
    pub fn local_guardian_id(&self) -> Option<u8> {
        self.local_signers.first().map(|s| s.guardian_id)
    }

    /// Returns `true` when this node runs in distributed single-key guardian mode (holding ONLY
    /// 1 local ML-DSA-65 key instead of a local `M`-of-`N` quorum).
    pub fn is_distributed_single_key(&self) -> bool {
        self.distributed_single_key || self.local_signers.len() < self.threshold as usize
    }

    /// Return all registered `guardian_id`s sorted strictly ascending (for deterministic leader election).
    pub fn sorted_guardian_ids(&self) -> Vec<u8> {
        self.guardians.keys().copied().collect()
    }

    /// Sign `digest` with this server's single local ML-DSA-65 key.
    pub fn sign_local_digest(&self, digest: &Hash32) -> FedResult<GuardianSignature> {
        let signer = self
            .local_signers
            .first()
            .ok_or_else(|| FedError::Quorum("no local ML-DSA-65 signer configured".into()))?;
        signer.sign(digest)
    }

    /// Verify a single guardian's ML-DSA-65 signature over `digest` against static `descriptors`.
    pub fn verify_single_sig(&self, guardian_id: u8, digest: &Hash32, sig: &[u8]) -> FedResult<()> {
        if !self.guardians.contains_key(&guardian_id) {
            return Err(FedError::Quorum(format!(
                "unknown guardian_id {guardian_id} not in federation descriptors"
            )));
        }
        let ok = self
            .parsed_pks
            .get(&guardian_id)
            .is_some_and(|pk| verify_mldsa65_with_pk(pk, digest, sig));
        if !ok {
            return Err(FedError::Quorum(format!(
                "invalid ML-DSA-65 signature from guardian_id {guardian_id}"
            )));
        }
        Ok(())
    }

    /// Sign an arbitrary digest using local guardian keys (at least `threshold` required for local quorum).
    pub fn sign_quorum_digest(&self, digest: &Hash32) -> FedResult<Vec<GuardianSignature>> {
        if self.local_signers.len() < self.threshold as usize {
            return Err(FedError::Quorum(format!(
                "local BFT signers ({}) below quorum threshold ({})",
                self.local_signers.len(),
                self.threshold
            )));
        }
        let mut sigs = Vec::with_capacity(self.threshold as usize);
        for signer in self.local_signers.iter().take(self.threshold as usize) {
            sigs.push(signer.sign(digest)?);
        }
        Ok(sigs)
    }

    /// Produce `>= M` ML-DSA-65 signatures attesting to an `EpochAttestation`.
    pub fn attest_epoch(
        &self,
        attestation: &EpochAttestation,
    ) -> FedResult<Vec<GuardianSignature>> {
        let digest = attestation.digest();
        self.sign_quorum_digest(&digest)
    }

    /// Verify that `sigs` contains at least `threshold` valid ML-DSA-65 signatures from
    /// distinct registered guardians over `digest`.
    pub fn verify_quorum_digest(
        &self,
        digest: &Hash32,
        sigs: &[GuardianSignature],
    ) -> FedResult<()> {
        if sigs.len() > self.guardians.len() {
            return Err(FedError::Quorum(format!(
                "quorum signature count {} exceeds guardian count {}",
                sigs.len(),
                self.guardians.len()
            )));
        }
        let mut valid_signers = BTreeSet::new();
        for s in sigs {
            if !valid_signers.contains(&s.guardian_id)
                && self
                    .parsed_pks
                    .get(&s.guardian_id)
                    .is_some_and(|pk| verify_mldsa65_with_pk(pk, digest, &s.signature))
            {
                valid_signers.insert(s.guardian_id);
            }
        }
        if valid_signers.len() < self.threshold as usize {
            return Err(FedError::Quorum(format!(
                "valid ML-DSA-65 quorum signatures {} < threshold {}",
                valid_signers.len(),
                self.threshold
            )));
        }
        Ok(())
    }

    /// Verify an `EpochAttestation` against `>= M` registered guardians.
    pub fn verify_epoch_attestation(
        &self,
        attestation: &EpochAttestation,
        sigs: &[GuardianSignature],
    ) -> FedResult<()> {
        self.verify_quorum_digest(&attestation.digest(), sigs)
    }
}

/// Deterministic, monotonically non-decreasing BFT consensus clock per SIP-0002 v1.1 §3.5.
///
/// Computes `max(prev_epoch_timestamp, median(voting_guardian_timestamps))`, clamped by
/// `max_step_secs` per epoch so `<= f` Byzantine guardians cannot stall or fast-forward `locktime`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusClock {
    pub epoch_timestamp: u64,
    pub max_step_secs: u64,
}

impl ConsensusClock {
    pub fn new(initial_timestamp: u64, max_step_secs: u64) -> Self {
        Self {
            epoch_timestamp: initial_timestamp,
            max_step_secs: max_step_secs.max(1),
        }
    }

    /// Advance the consensus clock deterministically from `voting_guardian_timestamps` (must have
    /// at least `threshold` observations).
    pub fn advance(&mut self, voting_guardian_timestamps: &[u64], threshold: u8) -> FedResult<u64> {
        if voting_guardian_timestamps.len() < threshold as usize {
            return Err(FedError::Quorum(format!(
                "clock sample count {} < threshold {threshold}",
                voting_guardian_timestamps.len()
            )));
        }
        let mut sorted = voting_guardian_timestamps.to_vec();
        sorted.sort_unstable();
        let median = sorted[sorted.len() / 2];
        // When bootstrapped at deterministic genesis (`epoch_timestamp == 0` across independent
        // servers), adopt the `>= M` guardian median directly; on all subsequent epochs clamp
        // advancement to `[prev, prev + max_step_secs]`.
        let next = if self.epoch_timestamp == 0 {
            median
        } else {
            let clamped_upper = self.epoch_timestamp.saturating_add(self.max_step_secs);
            median.max(self.epoch_timestamp).min(clamped_upper)
        };
        self.epoch_timestamp = next;
        Ok(next)
    }
}

// ---------------------------------------------------------------------------
// Pluggable StarkVerifier trait (wired to `scruple_cash_zk::verify_swap_melt`)
// ---------------------------------------------------------------------------

/// Canonical public inputs verified by the STARK circuit for `/v1/swap` and `/v1/melt/xsl`
/// per SIP-0002 v1.1 §3.4 (aliased directly to `scruple_cash_zk::SwapMeltPublicInputs` to avoid
/// duplicating the struct and cloning its `Vec<Hash32>` fields on every verification).
pub type SwapMeltStatement = scruple_cash_zk::SwapMeltPublicInputs;

/// Abstract verifier for SIP-0002 STARK proofs.
///
/// Production deployments use `ScrupleCashZkVerifier` (calling `scruple_cash_zk::verify_swap_melt`).
/// Unit tests exercising federation storage/custody/melt state machines may inject a fast
/// deterministic test verifier (`DeterministicTestStarkVerifier`) that binds all public inputs
/// without running full FRI proving on every mock test.
pub trait StarkVerifier: Send + Sync {
    fn verify_swap_melt(&self, statement: &SwapMeltStatement, proof_bytes: &[u8]) -> FedResult<()>;
}

/// Production `StarkVerifier` wired directly to `scruple_cash_zk::verify_swap_melt`
/// (`suite_id = 0x01: PQ-STARK-BLAKE3`, genuine Winterfell FRI-based post-quantum STARK).
#[derive(Debug, Default, Clone, Copy)]
pub struct ScrupleCashZkVerifier;

impl StarkVerifier for ScrupleCashZkVerifier {
    fn verify_swap_melt(&self, statement: &SwapMeltStatement, proof_bytes: &[u8]) -> FedResult<()> {
        let proof = scruple_cash_zk::StarkProofBytes::new(proof_bytes.to_vec())
            .map_err(|e| FedError::StarkVerificationFailed(e.to_string()))?;
        scruple_cash_zk::verify_swap_melt(statement, &proof)
            .map_err(|e| FedError::StarkVerificationFailed(e.to_string()))
    }
}

/// Fast deterministic verifier for federation unit tests that verifies proof bytes equal
/// `BLAKE3("scruple-fed-test-stark-v1" || canonical_public_inputs)` so every public input
/// (including `bind_digest`, `in_tree_id`, `out_tree_id`, `anchor_root`, `nullifiers`,
/// `out_commitments`, `in_lock_hashes`, `melt_amount`, `fee`) is strictly bound and any 1-bit
/// tamper is immediately rejected.
#[derive(Debug, Default, Clone, Copy)]
pub struct TestDigestStarkVerifier;

impl TestDigestStarkVerifier {
    pub fn make_test_proof(statement: &SwapMeltStatement) -> Vec<u8> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"scruple-fed-test-stark-v1");
        hasher.update(&statement.federation_id);
        hasher.update(&statement.in_tree_id.to_le_bytes());
        hasher.update(&statement.out_tree_id.to_le_bytes());
        hasher.update(&statement.anchor_root);
        hasher.update(&[statement.nullifiers.len() as u8]);
        for nf in &statement.nullifiers {
            hasher.update(nf);
        }
        hasher.update(&[statement.out_commitments.len() as u8]);
        for cm in &statement.out_commitments {
            hasher.update(cm);
        }
        hasher.update(&[statement.in_lock_hashes.len() as u8]);
        for lh in &statement.in_lock_hashes {
            hasher.update(lh);
        }
        hasher.update(&statement.melt_amount.to_le_bytes());
        hasher.update(&statement.fee.to_le_bytes());
        hasher.update(&statement.bind_digest);
        hasher.finalize().as_bytes().to_vec()
    }
}

impl StarkVerifier for TestDigestStarkVerifier {
    fn verify_swap_melt(&self, statement: &SwapMeltStatement, proof_bytes: &[u8]) -> FedResult<()> {
        if proof_bytes.is_empty() || proof_bytes.len() > MAX_STARK_PROOF_BYTES {
            return Err(FedError::StarkVerificationFailed(format!(
                "invalid proof length {}",
                proof_bytes.len()
            )));
        }
        let expected = Self::make_test_proof(statement);
        if proof_bytes != expected.as_slice() {
            return Err(FedError::StarkVerificationFailed(
                "test proof digest mismatch (tampered public input or bind_digest)".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple_cash_core::PK_LEN;

    #[test]
    fn mldsa65_quorum_attestation_and_tamper_rejection() {
        let mut signers = Vec::new();
        let mut descs = Vec::new();
        for i in 0u8..4 {
            let kp = GuardianBftKeypair::from_seed(i, &[i + 1; 32]);
            descs.push(GuardianDescriptor {
                guardian_id: i,
                name: format!("g{i}"),
                url: format!("https://g{i}.example.test"),
                mldsa65_pk: kp.public_key.to_vec(),
                cold_master_pk: [i + 10; PK_LEN],
                hot_master_pk: [i + 20; PK_LEN],
            });
            signers.push(kp);
        }
        let quorum = GuardianQuorum::new(3, &descs, signers).unwrap();
        let att = EpochAttestation {
            federation_id: [0x11; 32],
            epoch_id: 7,
            epoch_timestamp: 1_800_000_123,
            tree_id: 0,
            leaf_count: 42,
            anchor_root: [0x22; 32],
        };
        let sigs = quorum.attest_epoch(&att).unwrap();
        assert_eq!(sigs.len(), 3);
        quorum.verify_epoch_attestation(&att, &sigs).unwrap();

        // Only 2 sigs (< M=3) must fail.
        assert!(quorum.verify_epoch_attestation(&att, &sigs[..2]).is_err());

        // Duplicate signer sig cannot satisfy quorum.
        let dup = vec![sigs[0].clone(), sigs[0].clone(), sigs[1].clone()];
        assert!(quorum.verify_epoch_attestation(&att, &dup).is_err());

        // Tampered root fails.
        let mut bad_att = att.clone();
        bad_att.anchor_root[0] ^= 0x01;
        assert!(quorum.verify_epoch_attestation(&bad_att, &sigs).is_err());
    }

    #[test]
    fn consensus_clock_is_monotonic_and_clamps_byzantine_outliers() {
        let mut clk = ConsensusClock::new(1_800_000_000, 300);
        // 1 Byzantine guardian reports far-future timestamp; median of 4 is 1_800_000_100.
        let ts = clk
            .advance(
                &[1_800_000_050, 1_800_000_080, 1_800_000_100, 9_999_999_999],
                3,
            )
            .unwrap();
        assert_eq!(ts, 1_800_000_100);

        // Backward timestamps cannot move clock backwards.
        let ts2 = clk
            .advance(&[1_700_000_000, 1_750_000_000, 1_799_000_000], 3)
            .unwrap();
        assert_eq!(ts2, 1_800_000_100);

        // Even if all jump ahead by 10 hours, clamped to +300s per epoch.
        let ts3 = clk
            .advance(&[1_800_050_000, 1_800_060_000, 1_800_070_000], 3)
            .unwrap();
        assert_eq!(ts3, 1_800_000_400);

        // Deterministic genesis bootstrap (`initial_timestamp == 0`) adopts median directly,
        // then enforces normal clamping thereafter.
        let mut gen_clk = ConsensusClock::new(0, 300);
        let g1 = gen_clk
            .advance(&[1_750_000_000, 1_750_000_010, 1_999_999_999], 3)
            .unwrap();
        assert_eq!(g1, 1_750_000_010);
        let g2 = gen_clk
            .advance(&[1_750_050_000, 1_750_060_000, 1_750_070_000], 3)
            .unwrap();
        assert_eq!(g2, 1_750_000_310);
    }

    #[test]
    fn guardian_quorum_enforces_bft_intersection_invariant() {
        let make_guardians = |n: u8| -> (Vec<GuardianDescriptor>, Vec<GuardianBftKeypair>) {
            let mut descs = Vec::new();
            let mut signers = Vec::new();
            for i in 0..n {
                let kp = GuardianBftKeypair::from_seed(i, &[i + 7; 32]);
                descs.push(GuardianDescriptor {
                    guardian_id: i,
                    name: format!("g{i}"),
                    url: format!("https://g{i}.example.test"),
                    mldsa65_pk: kp.public_key.to_vec(),
                    cold_master_pk: [i + 1; PK_LEN],
                    hot_master_pk: [i + 2; PK_LEN],
                });
                signers.push(kp);
            }
            (descs, signers)
        };

        // Unsafe quorums (3M <= 2N) must be rejected.
        for (m, n) in [(2u8, 3u8), (2, 4), (3, 5), (4, 7), (1, 5)] {
            let (descs, signers) = make_guardians(n);
            let err = GuardianQuorum::new(m, &descs, signers).unwrap_err();
            assert!(
                matches!(err, FedError::Quorum(_)),
                "expected Quorum error for unsafe {m}-of-{n}, got {err:?}"
            );
        }

        // Safe quorums (3M > 2N) must succeed.
        for (m, n) in [(1u8, 1u8), (3, 4), (4, 5), (5, 7)] {
            let (descs, signers) = make_guardians(n);
            let q = GuardianQuorum::new(m, &descs, signers).unwrap();
            assert_eq!(q.threshold, m);
            assert_eq!(q.guardians.len(), n as usize);
        }
    }
}
