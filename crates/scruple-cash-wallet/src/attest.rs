//! Post-quantum `$M$-of-$N$` NIST FIPS-204 ML-DSA-65 root attestation verification and
//! 1,024-leaf privacy subtree Merkle path reconstruction per SIP-0002 §5.1, §6.1, & §8.5.

use std::ops::Deref;

use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};

pub use scruple_cash_core::crypto::{
    epoch_attestation_digest, DOMAIN_EPOCH_ATTEST, MLDSA65_BFT_CONTEXT,
};
use scruple_cash_core::{
    compute_federation_id, compute_mint_quote_attestation_digest_for, merkle_leaf_hash,
    merkle_node_hash, validate_bft_quorum_numbers, validate_federation_quorum,
    validate_guardian_descriptors, FederationInfo, GuardianSignature, Hash32, MerklePath,
    MerkleRootResponse, MerkleSubtreeResponse, MintQuote, MintResponse, SwapResponse, TreeState,
    TREE_DEPTH,
};

use crate::error::{WalletError, WalletResult};

/// A `MerkleRootResponse` whose `$M$-of-$N$` ML-DSA-65 quorum attestation has already been
/// verified against a `FederationInfo`. Enforces at compile time that unverified roots cannot be
/// passed to `verify_subtree_attestation_against_verified_root`.
#[derive(Debug, Clone)]
pub(crate) struct VerifiedMerkleRoot(MerkleRootResponse);

impl VerifiedMerkleRoot {
    pub(crate) fn into_inner(self) -> MerkleRootResponse {
        self.0
    }
}

impl Deref for VerifiedMerkleRoot {
    type Target = MerkleRootResponse;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Verify a single FIPS-204 ML-DSA-65 guardian signature over `digest`.
pub fn verify_mldsa65_sig(pk_bytes: &[u8], digest: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(pk_arr) = <[u8; ml_dsa_65::PK_LEN]>::try_from(pk_bytes) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; ml_dsa_65::SIG_LEN]>::try_from(sig_bytes) else {
        return false;
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    pk.verify(digest, &sig_arr, MLDSA65_BFT_CONTEXT)
}

/// Verify that `info` satisfies the normative SIP-0002 v1.1 §5.1 BFT quorum-intersection
/// invariant (`3M > 2N` in federated mode, `1-of-1` in single-operator mode) and that
/// `info.federation_id` matches the deterministic BLAKE3 commitment over
/// `(threshold, guardians_total, suite_id, sorted_guardian_descriptors)`.
pub fn verify_federation_info(info: &FederationInfo) -> WalletResult<()> {
    validate_federation_quorum(
        info.custody.mode,
        info.custody.threshold,
        info.custody.guardians_total,
    )
    .map_err(|e| WalletError::InvalidFederation(e.to_string()))?;
    if info.custody.guardians.len() != info.custody.guardians_total as usize {
        return Err(WalletError::InvalidFederation(format!(
            "guardian list length {} != guardians_total {}",
            info.custody.guardians.len(),
            info.custody.guardians_total
        )));
    }
    validate_guardian_descriptors(&info.custody.guardians)
        .map_err(|e| WalletError::InvalidFederation(e.to_string()))?;
    let computed = compute_federation_id(
        info.custody.threshold,
        info.custody.guardians_total,
        info.suite_id,
        &info.custody.guardians,
    )
    .map_err(|e| WalletError::InvalidFederation(e.to_string()))?;
    if computed != info.federation_id {
        return Err(WalletError::InvalidFederation(format!(
            "federation_id mismatch: info declared {}, computed {}",
            hex::encode(info.federation_id),
            hex::encode(computed)
        )));
    }
    for g in &info.custody.guardians {
        if g.mldsa65_pk.len() != ml_dsa_65::PK_LEN {
            return Err(WalletError::InvalidFederation(format!(
                "guardian {} has invalid ML-DSA-65 pubkey length {}",
                g.guardian_id,
                g.mldsa65_pk.len()
            )));
        }
    }
    Ok(())
}

/// Verify at least `threshold` distinct registered guardians produced valid ML-DSA-65 signatures
/// over `digest`, enforcing `3M > 2N` quorum numbers and `sigs.len() <= guardians_total` DoS cap.
fn verify_quorum_digest_sigs(
    info: &FederationInfo,
    digest: &Hash32,
    sigs: &[GuardianSignature],
    context_label: &str,
) -> WalletResult<()> {
    let n_listed = u8::try_from(info.custody.guardians.len()).map_err(|_| {
        WalletError::InvalidAttestation("guardian descriptor count overflows u8".into())
    })?;
    if n_listed != info.custody.guardians_total {
        return Err(WalletError::InvalidAttestation(format!(
            "guardian list length {n_listed} != guardians_total {}",
            info.custody.guardians_total
        )));
    }
    validate_bft_quorum_numbers(info.custody.threshold, info.custody.guardians_total)
        .map_err(|e| WalletError::InvalidAttestation(e.to_string()))?;
    validate_federation_quorum(
        info.custody.mode,
        info.custody.threshold,
        info.custody.guardians_total,
    )
    .map_err(|e| WalletError::InvalidAttestation(e.to_string()))?;

    let max_sigs = info.custody.guardians_total as usize;
    if sigs.len() > max_sigs {
        return Err(WalletError::InvalidAttestation(format!(
            "{context_label} guardian signature vector length {} exceeds guardians_total {max_sigs}",
            sigs.len()
        )));
    }

    let threshold = info.custody.threshold as usize;
    let mut valid_signers = Vec::with_capacity(threshold);
    for s in sigs {
        if valid_signers.contains(&s.guardian_id) {
            continue;
        }
        if let Some(desc) = info
            .custody
            .guardians
            .iter()
            .find(|g| g.guardian_id == s.guardian_id)
        {
            if verify_mldsa65_sig(&desc.mldsa65_pk, digest, &s.signature) {
                valid_signers.push(s.guardian_id);
                if valid_signers.len() >= threshold {
                    return Ok(());
                }
            }
        }
    }
    Err(WalletError::InvalidAttestation(format!(
        "{context_label} has {} valid ML-DSA-65 guardian signatures < threshold {}",
        valid_signers.len(),
        info.custody.threshold
    )))
}

/// Verify at least `threshold` distinct registered guardians produced valid ML-DSA-65 signatures
/// over the canonical `EpochAttestation` digest.
#[allow(clippy::too_many_arguments)]
pub fn verify_quorum_epoch_attestation(
    info: &FederationInfo,
    epoch_id: u64,
    epoch_timestamp: u64,
    tree_id: u32,
    leaf_count: u32,
    anchor_root: &Hash32,
    sigs: &[GuardianSignature],
) -> WalletResult<()> {
    let digest = epoch_attestation_digest(
        &info.federation_id,
        epoch_id,
        epoch_timestamp,
        tree_id,
        leaf_count,
        anchor_root,
    );
    verify_quorum_digest_sigs(info, &digest, sigs, "epoch attestation")
}

/// Verify that a `MintQuote` carries at least `threshold` distinct valid NIST FIPS-204 ML-DSA-65
/// guardian signatures over [`compute_mint_quote_attestation_digest_for`] (C7).
pub fn verify_mint_quote_sigs(info: &FederationInfo, quote: &MintQuote) -> WalletResult<()> {
    let digest = compute_mint_quote_attestation_digest_for(
        &info.federation_id,
        &quote.quote_id,
        &quote.address,
        quote.amount_grains,
        quote.expiry_unix,
        quote.claim_pubkey.as_ref(),
    );
    verify_quorum_digest_sigs(
        info,
        &digest,
        &quote.guardian_sigs,
        &format!("mint quote {}", quote.quote_id),
    )
}

/// Verify the `$M$-of-$N$` ML-DSA-65 attestation on `GET /v1/merkle/root/{tree_id}`.
pub fn verify_merkle_root_response(
    info: &FederationInfo,
    resp: &MerkleRootResponse,
) -> WalletResult<()> {
    verify_quorum_epoch_attestation(
        info,
        resp.epoch_id,
        resp.epoch_timestamp,
        resp.tree_id,
        resp.leaf_count,
        &resp.anchor_root,
        &resp.guardian_sigs,
    )
}

/// Verify a `MerkleRootResponse` (and optional expected `tree_id`) and wrap it in a
/// [`VerifiedMerkleRoot`] proof token.
pub(crate) fn verify_merkle_root_checked(
    info: &FederationInfo,
    resp: MerkleRootResponse,
    expected_tree_id: Option<u32>,
) -> WalletResult<VerifiedMerkleRoot> {
    if let Some(tid) = expected_tree_id {
        if resp.tree_id != tid {
            return Err(WalletError::InvalidResponse(format!(
                "merkle root response tree_id {} does not match expected {tid}",
                resp.tree_id
            )));
        }
    }
    verify_merkle_root_response(info, &resp)?;
    Ok(VerifiedMerkleRoot(resp))
}

/// Verify a `MintResponse` and return its committed [`VerifiedMerkleRoot`].
pub(crate) fn verify_mint_response_and_root(
    info: &FederationInfo,
    resp: &MintResponse,
    expected_leaf_count: usize,
) -> WalletResult<VerifiedMerkleRoot> {
    verify_mint_response(info, resp, expected_leaf_count)?;
    let last_idx = *resp.leaf_indices.iter().max().ok_or_else(|| {
        WalletError::InvalidResponse("mint response contained no leaf_indices".into())
    })?;
    let leaf_count = last_idx
        .checked_add(1)
        .ok_or_else(|| WalletError::InvalidAttestation("leaf_count overflow".into()))?;
    Ok(VerifiedMerkleRoot(MerkleRootResponse {
        tree_id: resp.tree_id,
        state: TreeState::Active,
        leaf_count,
        anchor_root: resp.new_root,
        epoch_id: resp.epoch_id,
        epoch_timestamp: resp.epoch_timestamp,
        guardian_sigs: resp.guardian_sigs.clone(),
    }))
}

/// Verify a `SwapResponse` and return its committed [`VerifiedMerkleRoot`] when `leaf_indices`
/// is non-empty.
pub(crate) fn verify_swap_response_and_root(
    info: &FederationInfo,
    resp: &SwapResponse,
    expected_leaf_count: usize,
    expected_request_id: &str,
    expected_out_tree_id: u32,
) -> WalletResult<Option<VerifiedMerkleRoot>> {
    verify_swap_response(
        info,
        resp,
        expected_leaf_count,
        expected_request_id,
        expected_out_tree_id,
    )?;
    let Some(&last_idx) = resp.leaf_indices.iter().max() else {
        return Ok(None);
    };
    let leaf_count = last_idx
        .checked_add(1)
        .ok_or_else(|| WalletError::InvalidAttestation("leaf_count overflow".into()))?;
    Ok(Some(VerifiedMerkleRoot(MerkleRootResponse {
        tree_id: resp.out_tree_id,
        state: TreeState::Active,
        leaf_count,
        anchor_root: resp.new_root,
        epoch_id: resp.epoch_id,
        epoch_timestamp: resp.epoch_timestamp,
        guardian_sigs: resp.guardian_sigs.clone(),
    })))
}

/// Verify the `$M$-of-$N$` ML-DSA-65 attestation and exact `leaf_indices` length on
/// `POST /v1/mint/xsl`.
pub fn verify_mint_response(
    info: &FederationInfo,
    resp: &MintResponse,
    expected_leaf_count: usize,
) -> WalletResult<()> {
    if resp.leaf_indices.len() != expected_leaf_count {
        return Err(WalletError::InvalidResponse(format!(
            "mint response returned {} leaf_indices, expected {expected_leaf_count}",
            resp.leaf_indices.len()
        )));
    }
    let Some(&last_idx) = resp.leaf_indices.iter().max() else {
        return Err(WalletError::InvalidResponse(
            "mint response contained no leaf_indices".into(),
        ));
    };
    let leaf_count = last_idx
        .checked_add(1)
        .ok_or_else(|| WalletError::InvalidAttestation("leaf_count overflow".into()))?;
    verify_quorum_epoch_attestation(
        info,
        resp.epoch_id,
        resp.epoch_timestamp,
        resp.tree_id,
        leaf_count,
        &resp.new_root,
        &resp.guardian_sigs,
    )
}

/// Verify the `$M$-of-$N$` ML-DSA-65 attestation, `request_id`, `out_tree_id`, and exact
/// `leaf_indices` length on `POST /v1/swap`.
pub fn verify_swap_response(
    info: &FederationInfo,
    resp: &SwapResponse,
    expected_leaf_count: usize,
    expected_request_id: &str,
    expected_out_tree_id: u32,
) -> WalletResult<()> {
    if resp.request_id != expected_request_id {
        return Err(WalletError::InvalidResponse(format!(
            "swap response request_id {:?} does not match expected {:?}",
            resp.request_id, expected_request_id
        )));
    }
    if resp.out_tree_id != expected_out_tree_id {
        return Err(WalletError::InvalidResponse(format!(
            "swap response out_tree_id {} does not match expected {expected_out_tree_id}",
            resp.out_tree_id
        )));
    }
    if resp.leaf_indices.len() != expected_leaf_count {
        return Err(WalletError::InvalidResponse(format!(
            "swap response returned {} leaf_indices, expected {expected_leaf_count}",
            resp.leaf_indices.len()
        )));
    }
    if let Some(&last_idx) = resp.leaf_indices.iter().max() {
        let leaf_count = last_idx
            .checked_add(1)
            .ok_or_else(|| WalletError::InvalidAttestation("leaf_count overflow".into()))?;
        verify_quorum_epoch_attestation(
            info,
            resp.epoch_id,
            resp.epoch_timestamp,
            resp.out_tree_id,
            leaf_count,
            &resp.new_root,
            &resp.guardian_sigs,
        )?;
    }
    Ok(())
}

fn validate_subtree_structure(
    subtree: &MerkleSubtreeResponse,
    leaf_index: u32,
) -> WalletResult<u32> {
    if (subtree.bucket_height as usize) > TREE_DEPTH {
        return Err(WalletError::InvalidSubtree(format!(
            "bucket_height {} > TREE_DEPTH {TREE_DEPTH}",
            subtree.bucket_height
        )));
    }
    let bucket_size = 1u32 << subtree.bucket_height;
    if subtree.leaves.len() != bucket_size as usize {
        return Err(WalletError::InvalidSubtree(format!(
            "subtree leaves len {} != bucket_size {bucket_size}",
            subtree.leaves.len()
        )));
    }
    let expected_upper = TREE_DEPTH - subtree.bucket_height as usize;
    if subtree.upper_siblings.len() != expected_upper {
        return Err(WalletError::InvalidSubtree(format!(
            "upper_siblings len {} != expected {expected_upper}",
            subtree.upper_siblings.len()
        )));
    }
    let expected_bucket = leaf_index / bucket_size;
    if expected_bucket != subtree.bucket_index {
        return Err(WalletError::InvalidSubtree(format!(
            "leaf_index {leaf_index} belongs to bucket {expected_bucket}, not {}",
            subtree.bucket_index
        )));
    }
    Ok(bucket_size)
}

/// Verify that a `MerkleSubtreeResponse` is internally consistent with `resp.anchor_root`, and
/// extract the full depth-28 `MerklePath` for `leaf_index` committing to `expected_cm`.
///
/// If `attested_root` is provided (from a verified `GET /v1/merkle/root/{tree_id}`), also
/// verifies the subtree's `$M$-of-$N$` ML-DSA-65 attestation against the quorum!
pub fn verify_and_extract_subtree_path(
    info: &FederationInfo,
    subtree: &MerkleSubtreeResponse,
    attested_root: Option<&MerkleRootResponse>,
    leaf_index: u32,
    expected_cm: &Hash32,
) -> WalletResult<MerklePath> {
    validate_subtree_structure(subtree, leaf_index)?;

    if let Some(root_resp) = attested_root {
        let verified = verify_merkle_root_checked(info, root_resp.clone(), None)?;
        verify_subtree_attestation_against_verified_root(info, subtree, &verified)?;
    }

    extract_verified_subtree_path(subtree, leaf_index, expected_cm)
}

/// Verify a `MerkleSubtreeResponse`'s anchor root and `$M$-of-$N$` ML-DSA-65 attestation against
/// an already-verified [`VerifiedMerkleRoot`], skipping redundant ML-DSA-65 re-verification when
/// the attested epoch fields and `guardian_sigs` are identical to `verified_root`.
pub(crate) fn verify_subtree_attestation_against_verified_root(
    info: &FederationInfo,
    subtree: &MerkleSubtreeResponse,
    verified_root: &VerifiedMerkleRoot,
) -> WalletResult<()> {
    if verified_root.anchor_root != subtree.anchor_root {
        return Err(WalletError::InvalidSubtree(format!(
            "subtree anchor_root {} does not match attested root {}",
            hex::encode(subtree.anchor_root),
            hex::encode(verified_root.anchor_root)
        )));
    }
    let same_attestation = subtree.epoch_id == verified_root.epoch_id
        && subtree.epoch_timestamp == verified_root.epoch_timestamp
        && subtree.tree_id == verified_root.tree_id
        && subtree.guardian_sigs == verified_root.guardian_sigs;
    if !same_attestation {
        verify_quorum_epoch_attestation(
            info,
            subtree.epoch_id,
            subtree.epoch_timestamp,
            subtree.tree_id,
            verified_root.leaf_count,
            &subtree.anchor_root,
            &subtree.guardian_sigs,
        )?;
    }
    Ok(())
}

/// Extract and cryptographically verify the depth-28 `MerklePath` for `leaf_index` committing to
/// `expected_cm` from a `MerkleSubtreeResponse` whose `anchor_root` has already been verified.
pub(crate) fn extract_verified_subtree_path(
    subtree: &MerkleSubtreeResponse,
    leaf_index: u32,
    expected_cm: &Hash32,
) -> WalletResult<MerklePath> {
    let bucket_size = validate_subtree_structure(subtree, leaf_index)?;

    let local_idx = (leaf_index % bucket_size) as usize;
    let expected_leaf_hash = merkle_leaf_hash(expected_cm);
    if subtree.leaves[local_idx] != expected_leaf_hash {
        return Err(WalletError::InvalidSubtree(format!(
            "leaf {leaf_index} in bucket {} does not match expected note commitment",
            subtree.bucket_index
        )));
    }

    // Build bottom `bucket_height` levels in-place to extract the lower sibling path.
    let mut siblings = Vec::with_capacity(TREE_DEPTH);
    let mut level_nodes = subtree.leaves.clone();
    let mut cur_idx = local_idx;
    for _ in 0..subtree.bucket_height {
        siblings.push(level_nodes[cur_idx ^ 1]);
        let half = level_nodes.len() / 2;
        for i in 0..half {
            level_nodes[i] = merkle_node_hash(&level_nodes[2 * i], &level_nodes[2 * i + 1]);
        }
        level_nodes.truncate(half);
        cur_idx >>= 1;
    }
    siblings.extend_from_slice(&subtree.upper_siblings);

    let path = MerklePath { siblings };
    if !path.verify(expected_cm, leaf_index, &subtree.anchor_root) {
        return Err(WalletError::InvalidSubtree(
            "reconstructed depth-28 Merkle path does not verify against anchor_root".into(),
        ));
    }
    Ok(path)
}
