use std::collections::BTreeSet;

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CoreError, CoreResult};
use crate::params::{validate_bft_quorum_numbers, validate_note_amount};
use crate::protocol::{GuardianDescriptor, MintOutputSpec, RecoveryHintEnvelope};
use crate::sqisign::{
    check_signature_hints_fast, validate_public_key_curve, verify_signature, PK_LEN, SIG_LEN,
};

/// 256-bit hash / digest size in bytes.
pub const HASH_LEN: usize = 32;

/// 32-byte hash, commitment, nullifier, or secret digest.
pub type Hash32 = [u8; HASH_LEN];

/// 16-byte unlinkable recovery hint lookup tag.
pub type HintTag = [u8; 16];

/// Lock hash value for standard unconditional bearer notes (`[0u8; 32]`).
pub const BEARER_LOCK_HASH: Hash32 = [0u8; 32];

// --- Exact SIP-0002 v1.1 BLAKE3 Domain Separation Tags ---

pub const DOMAIN_FEDERATION: &[u8] = b"scruple-ecash-fed-v1";
pub const DOMAIN_NOTE_ID: &[u8] = b"scruple-ecash-noteid-v1";
pub const DOMAIN_COMMITMENT: &[u8] = b"scruple-ecash-cm-v1";
pub const DOMAIN_NULLIFIER: &[u8] = b"scruple-ecash-nf-v1";
pub const DOMAIN_MERKLE_LEAF: &[u8] = b"scruple-ecash-mleaf-v1";
pub const DOMAIN_MERKLE_NODE: &[u8] = b"scruple-ecash-mnode-v1";
pub const DOMAIN_SECRET: &[u8] = b"scruple-ecash-secret-v1";
/// Domain separation tag for deterministic outgoing sent-note secret derivation (sender-side recovery).
pub const DOMAIN_SEND_SECRET: &[u8] = b"scruple-ecash-send-secret-v1";
/// Optional application-layer context-bound note secret derivation (SIP-0002 §3.7).
pub const DOMAIN_CONTEXT: &[u8] = b"scruple-ecash-context-v1";
pub const DOMAIN_HINT: &[u8] = b"scruple-ecash-hint-v1";
pub const DOMAIN_P2PK: &[u8] = b"scruple-ecash-p2pk-v1";
pub const DOMAIN_HTLC: &[u8] = b"scruple-ecash-htlc-v1";
pub const DOMAIN_HTLC_SHA256: &[u8] = b"scruple-ecash-htlc-sha256-v1";
pub const DOMAIN_SPEND: &[u8] = b"scruple-ecash-spend-v1";
pub const DOMAIN_TOKEN: &[u8] = b"scruple-ecash-token-v1";
pub const DOMAIN_BIND: &[u8] = b"scruple-ecash-bind-v1";
pub const DOMAIN_MINT_QUOTE: &[u8] = b"scruple-ecash-mint-quote-v1";
/// Domain separation tag for v2 owner-bound `MintQuote` guardian attestations committing `claim_pubkey`.
pub const DOMAIN_MINT_QUOTE_V2: &[u8] = b"scruple-ecash-mint-quote-v2";
/// Domain separation tag for SQIsign owner claim signatures on `POST /v1/mint/xsl`.
pub const DOMAIN_MINT_CLAIM: &[u8] = b"scruple-ecash-mint-claim-v1";
/// Domain separation tag for deterministic per-quote SQIsign mint claim key derivation.
pub const DOMAIN_MINT_CLAIM_HD: &[u8] = b"scruple-ecash-mint-claim-hd-v1";
/// Domain separation tag for canonical epoch Merkle root attestation messages.
pub const DOMAIN_EPOCH_ATTEST: &[u8] = b"scruple-ecash-epoch-v1";

// --- Exact SIP-0003 BLAKE3 Domain Separation Tags ---

/// Domain separation tag for one-way 64-byte child sub-seed derivation.
pub const DOMAIN_SUBSEED: &[u8] = b"scruple-subseed-v1";
/// Domain separation tag for the 4-byte checksum of an `xslsubA...` sub-seed envelope.
pub const DOMAIN_SUBSEED_TOKEN: &[u8] = b"scruple-subseed-token-v1";
/// Domain separation context passed to FIPS-204 ML-DSA-65 for all SIP-0002 BFT attestations.
pub const MLDSA65_BFT_CONTEXT: &[u8] = b"scruple-ecash-bft-v1";

/// Context byte for `bind_digest` on `POST /v1/swap`.
pub const BIND_CONTEXT_SWAP: u8 = 0x01;
/// Context byte for `bind_digest` on `POST /v1/melt/xsl`.
pub const BIND_CONTEXT_MELT: u8 = 0x02;

/// Raw BLAKE3-256 hash: `BLAKE3(data)`.
pub fn blake3_hash(data: &[u8]) -> Hash32 {
    *blake3::hash(data).as_bytes()
}

/// Domain-separated BLAKE3-256 hash: `BLAKE3(domain || data)`.
pub fn blake3_domain(domain: &[u8], data: &[u8]) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

/// Compute a Lightning/Bitcoin-compatible plain SHA-256 HTLC preimage digest over an exact
/// 32-byte preimage:
///
/// `htlc_digest = SHA256(preimage_32)`
///
/// Un-tagged plain SHA-256 is required to interoperate natively with Lightning BOLT-11 payment
/// hashes and Bitcoin Script `OP_SHA256`; the fixed 32-byte preimage length prevents SHA-256
/// length-extension ambiguity, while the outer note commitment remains domain-separated via
/// [`DOMAIN_HTLC_SHA256`].
pub fn compute_htlc_sha256_digest(preimage: &Hash32) -> Hash32 {
    let digest = Sha256::digest(preimage);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Derive a context-bound 32-byte note secret per SIP-0002 §3.7:
///
/// `secret = BLAKE3("scruple-ecash-context-v1" || context_hash_32 || u32_le(note_index) || salt_32)`
pub fn compute_context_secret(context_hash: &Hash32, note_index: u32, salt: &Hash32) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_CONTEXT);
    hasher.update(context_hash);
    hasher.update(&note_index.to_le_bytes());
    hasher.update(salt);
    *hasher.finalize().as_bytes()
}

/// Compute the hiding note identifier safe to share with the federation on mint:
///
/// `note_id = BLAKE3("scruple-ecash-noteid-v1" || secret_32)`
pub fn compute_note_id(secret: &Hash32) -> Hash32 {
    blake3_domain(DOMAIN_NOTE_ID, secret)
}

/// Compute a note commitment leaf preimage:
///
/// `cm = BLAKE3("scruple-ecash-cm-v1" || fed_id_32 || u32_le(tree_id) || u64_le(amount) || lock_hash_32 || note_id_32)`
///
/// Enforces strict SIP-0002 v1.1 amount bounds: `1 <= amount < 2^62`.
pub fn compute_commitment(
    fed_id: &Hash32,
    tree_id: u32,
    amount: u64,
    lock_hash: &Hash32,
    note_id: &Hash32,
) -> CoreResult<Hash32> {
    validate_note_amount(amount)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_COMMITMENT);
    hasher.update(fed_id);
    hasher.update(&tree_id.to_le_bytes());
    hasher.update(&amount.to_le_bytes());
    hasher.update(lock_hash);
    hasher.update(note_id);
    Ok(*hasher.finalize().as_bytes())
}

/// Compute a spend nullifier binding the exact commitment `cm` to prevent secret-reuse collisions:
///
/// `nf = BLAKE3("scruple-ecash-nf-v1" || fed_id_32 || u32_le(tree_id) || cm_32 || secret_32)`
pub fn compute_nullifier(fed_id: &Hash32, tree_id: u32, cm: &Hash32, secret: &Hash32) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_NULLIFIER);
    hasher.update(fed_id);
    hasher.update(&tree_id.to_le_bytes());
    hasher.update(cm);
    hasher.update(secret);
    *hasher.finalize().as_bytes()
}

/// Compute the Merkle tree leaf hash for a note commitment:
///
/// `merkle_leaf(cm) = BLAKE3("scruple-ecash-mleaf-v1" || cm_32)`
pub fn merkle_leaf_hash(cm: &Hash32) -> Hash32 {
    blake3_domain(DOMAIN_MERKLE_LEAF, cm)
}

/// Compute an internal Merkle tree node hash:
///
/// `merkle_node(left, right) = BLAKE3("scruple-ecash-mnode-v1" || left_32 || right_32)`
pub fn merkle_node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_MERKLE_NODE);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Validate a slice of [`GuardianDescriptor`]s for federation formation and client verification:
///
/// - Every `guardian_id` is strictly unique (no duplicate guardian IDs).
/// - Every `mldsa65_pk` is non-empty and strictly unique.
/// - Every guardian's `cold_master_pk` and `hot_master_pk` passes full supersingular SQIsign
///   curve validation ([`validate_public_key_curve`]).
pub fn validate_guardian_descriptors(guardians: &[GuardianDescriptor]) -> CoreResult<()> {
    let mut seen_ids = BTreeSet::new();
    let mut seen_mldsa_pks = BTreeSet::new();
    for g in guardians {
        if !seen_ids.insert(g.guardian_id) {
            return Err(CoreError::InvalidFederation(format!(
                "duplicate guardian_id {}",
                g.guardian_id
            )));
        }
        if g.mldsa65_pk.is_empty() {
            return Err(CoreError::InvalidFederation(
                "guardian mldsa65_pk cannot be empty".into(),
            ));
        }
        if !seen_mldsa_pks.insert(g.mldsa65_pk.as_slice()) {
            return Err(CoreError::InvalidFederation(
                "duplicate guardian mldsa65_pk".into(),
            ));
        }
        validate_public_key_curve(&g.cold_master_pk).map_err(|_| {
            CoreError::InvalidFederation(format!(
                "guardian {} cold_master_pk failed SQIsign curve validation",
                g.guardian_id
            ))
        })?;
        validate_public_key_curve(&g.hot_master_pk).map_err(|_| {
            CoreError::InvalidFederation(format!(
                "guardian {} hot_master_pk failed SQIsign curve validation",
                g.guardian_id
            ))
        })?;
    }
    Ok(())
}

/// Compute the deterministic 32-byte `federation_id` per SIP-0002 v1.1 §5.1:
///
/// ```text
/// guardian_desc_i = u32_le(mldsa65_pk_i.len()) || mldsa65_pk_i
///                   || cold_sqisign_master_pk_i (83 B)
///                   || hot_sqisign_master_pk_i (83 B)
/// // sorted strictly ascending by mldsa65_pk_i
/// federation_id = BLAKE3("scruple-ecash-fed-v1" || u8(M) || u8(N) || u8(suite_id) || sorted_guardian_descriptors)
/// ```
///
/// Enforces `3M > 2N` quorum safety and validates all guardian descriptors via
/// [`validate_guardian_descriptors`].
pub fn compute_federation_id(
    threshold: u8,
    total: u8,
    suite_id: u8,
    guardians: &[GuardianDescriptor],
) -> CoreResult<Hash32> {
    validate_bft_quorum_numbers(threshold, total)?;
    if guardians.len() != total as usize {
        return Err(CoreError::InvalidFederation(format!(
            "guardian descriptor count {} != total {total}",
            guardians.len()
        )));
    }
    if suite_id == 0 {
        return Err(CoreError::InvalidFederation("suite_id cannot be 0".into()));
    }

    validate_guardian_descriptors(guardians)?;

    let mut sorted: Vec<&GuardianDescriptor> = guardians.iter().collect();
    sorted.sort_by(|a, b| a.mldsa65_pk.cmp(&b.mldsa65_pk));

    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_FEDERATION);
    hasher.update(&[threshold, total, suite_id]);
    for g in sorted {
        g.update_canonical_hash(&mut hasher);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Compute the canonical 32-byte `EpochAttestation` digest committed by `$M$-of-$N$` FIPS-204
/// ML-DSA-65 guardian quorum signatures:
///
/// ```text
/// BLAKE3(
///     "scruple-ecash-epoch-v1"
///     || federation_id (32 B)
///     || u64_le(epoch_id)
///     || u64_le(epoch_timestamp)
///     || u32_le(tree_id)
///     || u32_le(leaf_count)
///     || anchor_root (32 B)
/// )
/// ```
pub fn epoch_attestation_digest(
    federation_id: &Hash32,
    epoch_id: u64,
    epoch_timestamp: u64,
    tree_id: u32,
    leaf_count: u32,
    anchor_root: &Hash32,
) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_EPOCH_ATTEST);
    hasher.update(federation_id);
    hasher.update(&epoch_id.to_le_bytes());
    hasher.update(&epoch_timestamp.to_le_bytes());
    hasher.update(&tree_id.to_le_bytes());
    hasher.update(&leaf_count.to_le_bytes());
    hasher.update(anchor_root);
    *hasher.finalize().as_bytes()
}

/// Compute the canonical quorum attestation digest for a [`crate::MintQuote`] (C7):
///
/// ```text
/// BLAKE3(
///     "scruple-ecash-mint-quote-v1"
///     || fed_id (32 B)
///     || u32_le(quote_id.len()) || quote_id
///     || u32_le(address.len())  || address
///     || u64_le(amount_grains)
///     || u64_le(expiry_unix)
/// )
/// ```
pub fn compute_mint_quote_attestation_digest(
    fed_id: &Hash32,
    quote_id: &str,
    address: &str,
    amount_grains: u64,
    expiry_unix: u64,
) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_MINT_QUOTE);
    hasher.update(fed_id);
    hasher.update(&(quote_id.len() as u32).to_le_bytes());
    hasher.update(quote_id.as_bytes());
    hasher.update(&(address.len() as u32).to_le_bytes());
    hasher.update(address.as_bytes());
    hasher.update(&amount_grains.to_le_bytes());
    hasher.update(&expiry_unix.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Compute the canonical quorum attestation digest for a [`crate::MintQuote`] with an optional
/// owner `claim_pubkey`:
///
/// - When `claim_pubkey` is `None` (legacy pre-owner-binding quotes): identical to
///   [`compute_mint_quote_attestation_digest`] (`"scruple-ecash-mint-quote-v1"`).
/// - When `claim_pubkey` is `Some(pk)` (all owner-bound quotes):
///   ```text
///   BLAKE3(
///       "scruple-ecash-mint-quote-v2"
///       || fed_id (32 B)
///       || u32_le(quote_id.len()) || quote_id
///       || u32_le(address.len())  || address
///       || u64_le(amount_grains)
///       || u64_le(expiry_unix)
///       || claim_pubkey (83 B)
///   )
///   ```
pub fn compute_mint_quote_attestation_digest_for(
    fed_id: &Hash32,
    quote_id: &str,
    address: &str,
    amount_grains: u64,
    expiry_unix: u64,
    claim_pubkey: Option<&[u8; PK_LEN]>,
) -> Hash32 {
    let Some(pk) = claim_pubkey else {
        return compute_mint_quote_attestation_digest(
            fed_id,
            quote_id,
            address,
            amount_grains,
            expiry_unix,
        );
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_MINT_QUOTE_V2);
    hasher.update(fed_id);
    hasher.update(&(quote_id.len() as u32).to_le_bytes());
    hasher.update(quote_id.as_bytes());
    hasher.update(&(address.len() as u32).to_le_bytes());
    hasher.update(address.as_bytes());
    hasher.update(&amount_grains.to_le_bytes());
    hasher.update(&expiry_unix.to_le_bytes());
    hasher.update(pk);
    *hasher.finalize().as_bytes()
}

/// Compute the canonical domain-separated digest signed by the mint quote owner's SQIsign
/// `claim_pubkey` when claiming a `PAID` deposit via `POST /v1/mint/xsl`:
///
/// ```text
/// BLAKE3(
///     "scruple-ecash-mint-claim-v1"
///     || fed_id (32 B)
///     || u32_le(quote_id.len()) || quote_id
///     || u32_le(tree_id)
///     || u64_le(credited_grains)
///     || u32_le(outputs.len())
///     || for each output in outputs:
///          u64_le(output.amount)
///          || output.lock_hash (32 B)
///          || output.note_id (32 B)
///          || (0x00 if recovery_hint is None, else 0x01 || tag (16 B) || u32_le(ct.len()) || ct)
/// )
/// ```
pub fn compute_mint_claim_digest(
    fed_id: &Hash32,
    quote_id: &str,
    tree_id: u32,
    credited_grains: u64,
    outputs: &[MintOutputSpec],
) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_MINT_CLAIM);
    hasher.update(fed_id);
    hasher.update(&(quote_id.len() as u32).to_le_bytes());
    hasher.update(quote_id.as_bytes());
    hasher.update(&tree_id.to_le_bytes());
    hasher.update(&credited_grains.to_le_bytes());
    hasher.update(&(outputs.len() as u32).to_le_bytes());
    for out in outputs {
        hasher.update(&out.amount.to_le_bytes());
        hasher.update(&out.lock_hash);
        hasher.update(&out.note_id);
        match &out.recovery_hint {
            None => {
                hasher.update(&[0u8]);
            }
            Some(hint) => {
                hasher.update(&[1u8]);
                hash_hint_envelope(&mut hasher, hint);
            }
        }
    }
    *hasher.finalize().as_bytes()
}

/// Verify an owner SQIsign signature over [`compute_mint_claim_digest`], including fast canonical
/// hint pre-checks before full SQIsign verification.
pub fn verify_mint_claim_signature(
    claim_pubkey: &[u8; PK_LEN],
    fed_id: &Hash32,
    quote_id: &str,
    tree_id: u32,
    credited_grains: u64,
    outputs: &[MintOutputSpec],
    claim_sig: &[u8; SIG_LEN],
) -> CoreResult<()> {
    check_signature_hints_fast(claim_pubkey, claim_sig)?;
    let digest = compute_mint_claim_digest(fed_id, quote_id, tree_id, credited_grains, outputs);
    verify_signature(claim_pubkey, &digest, claim_sig)
}

/// Sentinel byte separating `change_hints` from an optional Path B `refund_recovery_hint` inside
/// [`compute_hints_hash_with_refund`].
pub const REFUND_HINT_SENTINEL: u8 = 0xFF;

fn hash_hint_envelope(hasher: &mut blake3::Hasher, h: &RecoveryHintEnvelope) {
    hasher.update(&h.tag);
    hasher.update(&(h.ciphertext.len() as u32).to_le_bytes());
    hasher.update(&h.ciphertext);
}

/// Compute the canonical `hints_hash` committed inside `bind_digest` per SIP-0002 v1.1 §3.4:
///
/// - If `recovery_hints.is_empty()`, returns `[0u8; 32]`.
/// - Otherwise `BLAKE3(u32_le(len) || for each hint: tag_16 || u32_le(ct.len()) || ct)`.
pub fn compute_hints_hash(recovery_hints: &[RecoveryHintEnvelope]) -> Hash32 {
    compute_hints_hash_with_refund(recovery_hints, None)
}

/// Compute `hints_hash` committing both change `recovery_hints` and an optional Path B
/// `refund_recovery_hint`:
///
/// - When `refund_hint` is `None`: returns [`compute_hints_hash(change_hints)`] identically.
/// - When `refund_hint` is `Some(r)`:
///   ```text
///   BLAKE3(
///       u32_le(change_hints.len())
///       || for each h in change_hints: h.tag (16 B) || u32_le(h.ciphertext.len()) || h.ciphertext
///       || u8(0xFF)
///       || r.tag (16 B)
///       || u32_le(r.ciphertext.len())
///       || r.ciphertext
///   )
///   ```
pub fn compute_hints_hash_with_refund(
    change_hints: &[RecoveryHintEnvelope],
    refund_hint: Option<&RecoveryHintEnvelope>,
) -> Hash32 {
    if change_hints.is_empty() && refund_hint.is_none() {
        return [0u8; 32];
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(&(change_hints.len() as u32).to_le_bytes());
    for h in change_hints {
        hash_hint_envelope(&mut hasher, h);
    }
    if let Some(r) = refund_hint {
        hasher.update(&[REFUND_HINT_SENTINEL]);
        hash_hint_envelope(&mut hasher, r);
    }
    *hasher.finalize().as_bytes()
}

/// Compute the canonical `bind_digest` for `POST /v1/swap` per SIP-0002 v1.1 §3.4:
///
/// `BLAKE3("scruple-ecash-bind-v1" || 0x01 || u32_le(request_id.len()) || request_id || hints_hash)`
pub fn compute_swap_bind_digest(
    request_id: &str,
    recovery_hints: &[RecoveryHintEnvelope],
) -> Hash32 {
    let hints_hash = compute_hints_hash(recovery_hints);
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_BIND);
    hasher.update(&[BIND_CONTEXT_SWAP]);
    hasher.update(&(request_id.len() as u32).to_le_bytes());
    hasher.update(request_id.as_bytes());
    hasher.update(&hints_hash);
    *hasher.finalize().as_bytes()
}

/// Compute the canonical `bind_digest` for `POST /v1/melt/xsl` without a Path B
/// `refund_recovery_hint` (equivalent to [`compute_melt_bind_digest_with_refund`] with `None`).
#[allow(clippy::too_many_arguments)]
pub fn compute_melt_bind_digest(
    request_id: &str,
    quote_id: &str,
    recipient_addr_version: u8,
    recipient_addr_hash: &Hash32,
    payout_amount_grains: u64,
    refund_note_id: &Hash32,
    refund_lock_hash: &Hash32,
    recovery_hints: &[RecoveryHintEnvelope],
) -> Hash32 {
    compute_melt_bind_digest_with_refund(
        request_id,
        quote_id,
        recipient_addr_version,
        recipient_addr_hash,
        payout_amount_grains,
        refund_note_id,
        refund_lock_hash,
        recovery_hints,
        None,
    )
}

/// Compute the canonical `bind_digest` for `POST /v1/melt/xsl` committing to change
/// `recovery_hints` AND an optional Path B `refund_recovery_hint`:
///
/// ```text
/// hints_hash = compute_hints_hash_with_refund(recovery_hints, refund_recovery_hint)
/// BLAKE3(
///     "scruple-ecash-bind-v1"
///     || 0x02
///     || u32_le(request_id.len()) || request_id
///     || u32_le(quote_id.len())   || quote_id
///     || u8(recipient_addr_version)
///     || recipient_addr_hash (32 B)
///     || u64_le(payout_amount_grains)
///     || refund_note_id (32 B)
///     || refund_lock_hash (32 B)
///     || hints_hash (32 B)
/// )
/// ```
#[allow(clippy::too_many_arguments)]
pub fn compute_melt_bind_digest_with_refund(
    request_id: &str,
    quote_id: &str,
    recipient_addr_version: u8,
    recipient_addr_hash: &Hash32,
    payout_amount_grains: u64,
    refund_note_id: &Hash32,
    refund_lock_hash: &Hash32,
    recovery_hints: &[RecoveryHintEnvelope],
    refund_recovery_hint: Option<&RecoveryHintEnvelope>,
) -> Hash32 {
    let hints_hash = compute_hints_hash_with_refund(recovery_hints, refund_recovery_hint);
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_BIND);
    hasher.update(&[BIND_CONTEXT_MELT]);
    hasher.update(&(request_id.len() as u32).to_le_bytes());
    hasher.update(request_id.as_bytes());
    hasher.update(&(quote_id.len() as u32).to_le_bytes());
    hasher.update(quote_id.as_bytes());
    hasher.update(&[recipient_addr_version]);
    hasher.update(recipient_addr_hash);
    hasher.update(&payout_amount_grains.to_le_bytes());
    hasher.update(refund_note_id);
    hasher.update(refund_lock_hash);
    hasher.update(&hints_hash);
    *hasher.finalize().as_bytes()
}

/// Compute the external SQIsign spend authorization digest for P2PK/HTLC input notes
/// per SIP-0002 v1.1 §3.5:
///
/// ```text
/// spend_digest = BLAKE3(
///     "scruple-ecash-spend-v1"
///     || federation_id (32 B)
///     || u32_le(in_tree_id)
///     || u32_le(out_tree_id)
///     || u8(k_in)  || nullifiers[0..k_in]
///     || u8(k_out) || out_commitments[0..k_out]
///     || u64_le(melt_amount)
///     || u64_le(fee)
///     || bind_digest (32 B)
/// )
/// ```
#[allow(clippy::too_many_arguments)]
pub fn compute_spend_digest(
    federation_id: &Hash32,
    in_tree_id: u32,
    out_tree_id: u32,
    nullifiers: &[Hash32],
    out_commitments: &[Hash32],
    melt_amount: u64,
    fee: u64,
    bind_digest: &Hash32,
) -> CoreResult<Hash32> {
    let k_in = u8::try_from(nullifiers.len())
        .map_err(|_| CoreError::OutOfBounds("too many nullifiers".into()))?;
    let k_out = u8::try_from(out_commitments.len())
        .map_err(|_| CoreError::OutOfBounds("too many output commitments".into()))?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_SPEND);
    hasher.update(federation_id);
    hasher.update(&in_tree_id.to_le_bytes());
    hasher.update(&out_tree_id.to_le_bytes());
    hasher.update(&[k_in]);
    for nf in nullifiers {
        hasher.update(nf);
    }
    hasher.update(&[k_out]);
    for cm in out_commitments {
        hasher.update(cm);
    }
    hasher.update(&melt_amount.to_le_bytes());
    hasher.update(&fee.to_le_bytes());
    hasher.update(bind_digest);
    Ok(*hasher.finalize().as_bytes())
}

/// Validate a `POST /v1/mint/xsl` output specification batch per SIP-0002 v1.1 §6.2:
///
/// - Rejects empty `outputs`.
/// - Enforces `1 <= amount < 2^62` on every output.
/// - Rejects duplicate `note_id`s within the batch.
/// - Verifies `sum(outputs.amount) == credited_grains`.
/// - Returns the computed commitment `cm` for each output in `(fed_id, tree_id)`.
pub fn validate_and_compute_mint_commitments(
    fed_id: &Hash32,
    tree_id: u32,
    credited_grains: u64,
    outputs: &[MintOutputSpec],
) -> CoreResult<Vec<Hash32>> {
    if outputs.is_empty() {
        return Err(CoreError::OutOfBounds(
            "mint outputs cannot be empty".into(),
        ));
    }
    let mut seen_note_ids = BTreeSet::new();
    let mut total = 0u64;
    let mut commitments = Vec::with_capacity(outputs.len());
    for out in outputs {
        validate_note_amount(out.amount)?;
        if let Some(hint) = &out.recovery_hint {
            crate::hd::validate_recovery_hint_ciphertext(&hint.ciphertext)?;
        }
        if !seen_note_ids.insert(out.note_id) {
            return Err(CoreError::DuplicateNoteId);
        }
        total = total
            .checked_add(out.amount)
            .ok_or(CoreError::AmountOverflow)?;
        commitments.push(compute_commitment(
            fed_id,
            tree_id,
            out.amount,
            &out.lock_hash,
            &out.note_id,
        )?);
    }
    if total != credited_grains {
        return Err(CoreError::OutOfBounds(format!(
            "mint output sum {total} != credited_grains {credited_grains}"
        )));
    }
    Ok(commitments)
}

/// Complete client-side representation of a SIP-0002 eCash note preimage.
/// Zeroizes `secret` automatically on drop.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Note {
    #[zeroize(skip)]
    pub fed_id: Hash32,
    #[zeroize(skip)]
    pub tree_id: u32,
    #[zeroize(skip)]
    pub amount: u64,
    #[zeroize(skip)]
    pub lock_hash: Hash32,
    pub secret: Hash32,
}

impl Note {
    pub fn new(
        fed_id: Hash32,
        tree_id: u32,
        amount: u64,
        lock_hash: Hash32,
        secret: Hash32,
    ) -> CoreResult<Self> {
        validate_note_amount(amount)?;
        Ok(Self {
            fed_id,
            tree_id,
            amount,
            lock_hash,
            secret,
        })
    }

    pub fn new_bearer(
        fed_id: Hash32,
        tree_id: u32,
        amount: u64,
        secret: Hash32,
    ) -> CoreResult<Self> {
        Self::new(fed_id, tree_id, amount, BEARER_LOCK_HASH, secret)
    }

    pub fn note_id(&self) -> Hash32 {
        compute_note_id(&self.secret)
    }

    pub fn commitment(&self) -> CoreResult<Hash32> {
        compute_commitment(
            &self.fed_id,
            self.tree_id,
            self.amount,
            &self.lock_hash,
            &self.note_id(),
        )
    }

    pub fn nullifier(&self) -> CoreResult<Hash32> {
        let cm = self.commitment()?;
        Ok(compute_nullifier(
            &self.fed_id,
            self.tree_id,
            &cm,
            &self.secret,
        ))
    }

    pub fn merkle_leaf(&self) -> CoreResult<Hash32> {
        Ok(merkle_leaf_hash(&self.commitment()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{ADDR_VERSION_SQISIGN_L1, SUITE_PQ_STARK_BLAKE3};
    use crate::sqisign::{generate_keypair_from_seed, PK_LEN};

    fn make_valid_guardian(id: u8) -> GuardianDescriptor {
        let mut cold_seed = [0u8; 32];
        cold_seed[0] = 0x10;
        cold_seed[1] = id;
        let mut hot_seed = [0u8; 32];
        hot_seed[0] = 0x20;
        hot_seed[1] = id;
        let (cold_pk, _) = generate_keypair_from_seed(cold_seed);
        let (hot_pk, _) = generate_keypair_from_seed(hot_seed);
        GuardianDescriptor {
            guardian_id: id,
            name: format!("guardian-{id}"),
            url: format!("https://g{id}.example.com"),
            mldsa65_pk: vec![id + 1; 32],
            cold_master_pk: cold_pk,
            hot_master_pk: hot_pk,
        }
    }

    #[test]
    fn commitment_nullifier_domain_separation_and_secret_reuse_safety() {
        let fed_id = [0x11u8; 32];
        let secret = [0x22u8; 32];
        let note_id = compute_note_id(&secret);

        assert!(compute_commitment(&fed_id, 0, 0, &BEARER_LOCK_HASH, &note_id).is_err());
        assert!(compute_commitment(&fed_id, 0, 1u64 << 62, &BEARER_LOCK_HASH, &note_id).is_err());

        // Binding `cm` into `nf` prevents nullifier collisions even on accidental secret reuse.
        let cm_100 = compute_commitment(&fed_id, 0, 100, &BEARER_LOCK_HASH, &note_id).unwrap();
        let cm_200 = compute_commitment(&fed_id, 0, 200, &BEARER_LOCK_HASH, &note_id).unwrap();
        assert_ne!(cm_100, cm_200);

        let nf_100 = compute_nullifier(&fed_id, 0, &cm_100, &secret);
        let nf_200 = compute_nullifier(&fed_id, 0, &cm_200, &secret);
        assert_ne!(nf_100, nf_200);

        // Cross-tree isolation.
        let cm_tree1 = compute_commitment(&fed_id, 1, 100, &BEARER_LOCK_HASH, &note_id).unwrap();
        assert_ne!(cm_100, cm_tree1);
        let nf_tree1 = compute_nullifier(&fed_id, 1, &cm_tree1, &secret);
        assert_ne!(nf_100, nf_tree1);
    }

    #[test]
    fn federation_id_excludes_mutable_urls_validates_curves_and_rejects_duplicates() {
        let g1 = make_valid_guardian(1);
        let mut g1_rotated_url = g1.clone();
        g1_rotated_url.url = "https://new-g1.example.org".into();
        let g2 = make_valid_guardian(2);

        let id1 =
            compute_federation_id(2, 2, SUITE_PQ_STARK_BLAKE3, &[g1.clone(), g2.clone()]).unwrap();
        let id2 = compute_federation_id(2, 2, SUITE_PQ_STARK_BLAKE3, &[g2.clone(), g1_rotated_url])
            .unwrap();
        assert_eq!(id1, id2);

        // Duplicate mldsa65_pk rejected (even with distinct guardian_id).
        let mut g2_dup_pk = g2.clone();
        g2_dup_pk.mldsa65_pk = g1.mldsa65_pk.clone();
        assert!(
            compute_federation_id(2, 2, SUITE_PQ_STARK_BLAKE3, &[g1.clone(), g2_dup_pk]).is_err()
        );

        // Duplicate guardian_id rejected (even with distinct mldsa65_pk).
        let mut g2_dup_id = g2.clone();
        g2_dup_id.guardian_id = g1.guardian_id;
        assert!(
            compute_federation_id(2, 2, SUITE_PQ_STARK_BLAKE3, &[g1.clone(), g2_dup_id]).is_err()
        );

        // Invalid SQIsign curve in cold_master_pk or hot_master_pk rejected.
        let mut g2_bad_cold = g2.clone();
        g2_bad_cold.cold_master_pk = [0x11; PK_LEN];
        assert!(
            compute_federation_id(2, 2, SUITE_PQ_STARK_BLAKE3, &[g1.clone(), g2_bad_cold]).is_err()
        );
        let mut g2_bad_hot = g2.clone();
        g2_bad_hot.hot_master_pk = [0x22; PK_LEN];
        assert!(
            compute_federation_id(2, 2, SUITE_PQ_STARK_BLAKE3, &[g1.clone(), g2_bad_hot]).is_err()
        );

        // Unsafe BFT quorums (e.g. 2-of-3, 3-of-5) rejected by compute_federation_id.
        let g3_set: Vec<_> = (0..3).map(make_valid_guardian).collect();
        assert!(compute_federation_id(2, 3, SUITE_PQ_STARK_BLAKE3, &g3_set).is_err());
        assert!(compute_federation_id(3, 3, SUITE_PQ_STARK_BLAKE3, &g3_set).is_ok());

        let g5_set: Vec<_> = (0..5).map(make_valid_guardian).collect();
        assert!(compute_federation_id(3, 5, SUITE_PQ_STARK_BLAKE3, &g5_set).is_err());
        assert!(compute_federation_id(4, 5, SUITE_PQ_STARK_BLAKE3, &g5_set).is_ok());

        // 1-of-1 passes numeric 3M > 2N check (mode check enforced via validate_federation_quorum).
        assert!(compute_federation_id(1, 1, SUITE_PQ_STARK_BLAKE3, &[g1]).is_ok());
    }

    #[test]
    fn bind_digest_and_spend_digest_detect_single_bit_changes_and_refund_hint() {
        let hint = RecoveryHintEnvelope {
            tag: [0x55u8; 16],
            ciphertext: vec![0xAA; 68],
        };
        let refund_hint = RecoveryHintEnvelope {
            tag: [0x66u8; 16],
            ciphertext: vec![0xBB; 68],
        };
        let bd_swap = compute_swap_bind_digest("req_1", std::slice::from_ref(&hint));
        let bd_swap_other_req = compute_swap_bind_digest("req_2", std::slice::from_ref(&hint));
        let bd_swap_no_hints = compute_swap_bind_digest("req_1", &[]);
        assert_ne!(bd_swap, bd_swap_other_req);
        assert_ne!(bd_swap, bd_swap_no_hints);

        // hints_hash with None matches compute_hints_hash bit-for-bit; Some(r) differs even when change_hints is empty.
        assert_eq!(compute_hints_hash_with_refund(&[], None), [0u8; 32]);
        assert_eq!(
            compute_hints_hash_with_refund(std::slice::from_ref(&hint), None),
            compute_hints_hash(std::slice::from_ref(&hint))
        );
        assert_ne!(
            compute_hints_hash_with_refund(&[], Some(&refund_hint)),
            [0u8; 32]
        );
        assert_ne!(
            compute_hints_hash_with_refund(&[], Some(&refund_hint)),
            compute_hints_hash(std::slice::from_ref(&refund_hint))
        );

        let bd_melt = compute_melt_bind_digest(
            "req_1",
            "q_1",
            ADDR_VERSION_SQISIGN_L1,
            &[0x33u8; 32],
            50_000,
            &[0u8; 32],
            &[0u8; 32],
            &[],
        );
        let bd_melt_none = compute_melt_bind_digest_with_refund(
            "req_1",
            "q_1",
            ADDR_VERSION_SQISIGN_L1,
            &[0x33u8; 32],
            50_000,
            &[0u8; 32],
            &[0u8; 32],
            &[],
            None,
        );
        assert_eq!(bd_melt, bd_melt_none);

        let bd_melt_with_refund_hint = compute_melt_bind_digest_with_refund(
            "req_1",
            "q_1",
            ADDR_VERSION_SQISIGN_L1,
            &[0x33u8; 32],
            50_000,
            &[0x77u8; 32],
            &[0u8; 32],
            &[],
            Some(&refund_hint),
        );
        let mut tampered_refund = refund_hint.clone();
        tampered_refund.ciphertext[0] ^= 0x01;
        let bd_melt_tampered_refund = compute_melt_bind_digest_with_refund(
            "req_1",
            "q_1",
            ADDR_VERSION_SQISIGN_L1,
            &[0x33u8; 32],
            50_000,
            &[0x77u8; 32],
            &[0u8; 32],
            &[],
            Some(&tampered_refund),
        );
        assert_ne!(bd_melt_with_refund_hint, bd_melt_tampered_refund);

        let bd_melt_redirect = compute_melt_bind_digest(
            "req_1",
            "q_1",
            ADDR_VERSION_SQISIGN_L1,
            &[0x34u8; 32],
            50_000,
            &[0u8; 32],
            &[0u8; 32],
            &[],
        );
        assert_ne!(bd_melt, bd_melt_redirect);
        assert_ne!(bd_swap, bd_melt);

        let sd1 = compute_spend_digest(
            &[0x01; 32],
            0,
            1,
            &[[0x10; 32]],
            &[[0x20; 32]],
            0,
            1,
            &bd_swap,
        )
        .unwrap();
        let sd2 = compute_spend_digest(
            &[0x01; 32],
            0,
            1,
            &[[0x10; 32]],
            &[[0x20; 32]],
            0,
            2,
            &bd_swap,
        )
        .unwrap();
        assert_ne!(sd1, sd2);
    }

    #[test]
    fn mint_outputs_validation_rejects_duplicates_zero_and_mismatch() {
        let fed = [0x99u8; 32];
        let o1 = MintOutputSpec {
            amount: 3_000,
            lock_hash: BEARER_LOCK_HASH,
            note_id: [0x01; 32],
            recovery_hint: None,
        };
        let o2 = MintOutputSpec {
            amount: 2_000,
            lock_hash: BEARER_LOCK_HASH,
            note_id: [0x02; 32],
            recovery_hint: None,
        };

        let cms = validate_and_compute_mint_commitments(&fed, 0, 5_000, &[o1.clone(), o2.clone()])
            .unwrap();
        assert_eq!(cms.len(), 2);
        assert_ne!(cms[0], cms[1]);

        // Duplicate note_id rejected.
        assert!(matches!(
            validate_and_compute_mint_commitments(&fed, 0, 6_000, &[o1.clone(), o1.clone()]),
            Err(CoreError::DuplicateNoteId)
        ));

        // Sum mismatch rejected.
        assert!(validate_and_compute_mint_commitments(&fed, 0, 4_999, &[o1, o2]).is_err());

        // Empty outputs rejected.
        assert!(validate_and_compute_mint_commitments(&fed, 0, 0, &[]).is_err());
    }

    #[test]
    fn mint_quote_attestation_digest_is_domain_separated_and_collision_free() {
        let fed = [0x42u8; 32];
        let d1 =
            compute_mint_quote_attestation_digest(&fed, "mq_1", "xsl1zabc", 100_000, 1_800_000_000);
        let d2 =
            compute_mint_quote_attestation_digest(&fed, "mq_1", "xsl1zabd", 100_000, 1_800_000_000);
        let d3 =
            compute_mint_quote_attestation_digest(&fed, "mq_1x", "sl1zabc", 100_000, 1_800_000_000);
        let d4 =
            compute_mint_quote_attestation_digest(&fed, "mq_1", "xsl1zabc", 100_001, 1_800_000_000);
        let d5 =
            compute_mint_quote_attestation_digest(&fed, "mq_1", "xsl1zabc", 100_000, 1_800_000_001);
        assert_ne!(d1, d2);
        assert_ne!(
            d1, d3,
            "length-prefixed strings must prevent boundary ambiguity"
        );
        assert_ne!(d1, d4);
        assert_ne!(d1, d5);

        // v2 owner-bound attestation digest is distinct from v1 and binds claim_pubkey.
        let pk_a = [0x11u8; PK_LEN];
        let pk_b = [0x22u8; PK_LEN];
        assert_eq!(
            compute_mint_quote_attestation_digest_for(
                &fed,
                "mq_1",
                "xsl1zabc",
                100_000,
                1_800_000_000,
                None
            ),
            d1
        );
        let d_v2_a = compute_mint_quote_attestation_digest_for(
            &fed,
            "mq_1",
            "xsl1zabc",
            100_000,
            1_800_000_000,
            Some(&pk_a),
        );
        let d_v2_b = compute_mint_quote_attestation_digest_for(
            &fed,
            "mq_1",
            "xsl1zabc",
            100_000,
            1_800_000_000,
            Some(&pk_b),
        );
        assert_ne!(d_v2_a, d1);
        assert_ne!(d_v2_a, d_v2_b);
    }

    #[test]
    fn mint_claim_digest_and_signature_verify_and_bind_all_fields() {
        let fed = [0x42u8; 32];
        let (pk, sk) = crate::sqisign::generate_keypair_from_seed([0x77u8; 32]);
        let (other_pk, _other_sk) = crate::sqisign::generate_keypair_from_seed([0x88u8; 32]);
        let out = MintOutputSpec {
            amount: 5_000,
            lock_hash: BEARER_LOCK_HASH,
            note_id: [0x12u8; 32],
            recovery_hint: None,
        };
        let digest =
            compute_mint_claim_digest(&fed, "mq_abc", 0, 5_000, std::slice::from_ref(&out));
        let sig = crate::sqisign::sign_message(&sk, &digest).unwrap();

        // Valid signature verifies.
        verify_mint_claim_signature(
            &pk,
            &fed,
            "mq_abc",
            0,
            5_000,
            std::slice::from_ref(&out),
            &sig,
        )
        .unwrap();

        // Wrong pubkey fails.
        assert!(verify_mint_claim_signature(
            &other_pk,
            &fed,
            "mq_abc",
            0,
            5_000,
            std::slice::from_ref(&out),
            &sig,
        )
        .is_err());

        // Altered quote_id / tree_id / credited_grains / fed_id / outputs fail.
        assert!(verify_mint_claim_signature(
            &pk,
            &[0x43u8; 32],
            "mq_abc",
            0,
            5_000,
            std::slice::from_ref(&out),
            &sig,
        )
        .is_err());
        assert!(verify_mint_claim_signature(
            &pk,
            &fed,
            "mq_abd",
            0,
            5_000,
            std::slice::from_ref(&out),
            &sig,
        )
        .is_err());
        assert!(verify_mint_claim_signature(
            &pk,
            &fed,
            "mq_abc",
            1,
            5_000,
            std::slice::from_ref(&out),
            &sig,
        )
        .is_err());
        assert!(verify_mint_claim_signature(
            &pk,
            &fed,
            "mq_abc",
            0,
            5_001,
            std::slice::from_ref(&out),
            &sig,
        )
        .is_err());
        let mut tampered_out = out.clone();
        tampered_out.note_id = [0x99u8; 32];
        assert!(
            verify_mint_claim_signature(&pk, &fed, "mq_abc", 0, 5_000, &[tampered_out], &sig,)
                .is_err()
        );
    }

    #[test]
    fn epoch_attestation_digest_matches_canonical_layout() {
        let fed = [0x11u8; 32];
        let root = [0x22u8; 32];
        let got = epoch_attestation_digest(&fed, 7, 1_800_000_123, 2, 99, &root);
        let mut expected_buf = Vec::new();
        expected_buf.extend_from_slice(&fed);
        expected_buf.extend_from_slice(&7u64.to_le_bytes());
        expected_buf.extend_from_slice(&1_800_000_123u64.to_le_bytes());
        expected_buf.extend_from_slice(&2u32.to_le_bytes());
        expected_buf.extend_from_slice(&99u32.to_le_bytes());
        expected_buf.extend_from_slice(&root);
        assert_eq!(got, blake3_domain(DOMAIN_EPOCH_ATTEST, &expected_buf));
        assert_eq!(DOMAIN_EPOCH_ATTEST, b"scruple-ecash-epoch-v1");
        assert_eq!(MLDSA65_BFT_CONTEXT, b"scruple-ecash-bft-v1");
    }

    #[test]
    fn context_secret_matches_sip0002_section_3_7() {
        let ctx = [0xAAu8; 32];
        let salt = [0xBBu8; 32];
        let s0 = compute_context_secret(&ctx, 0, &salt);
        let s1 = compute_context_secret(&ctx, 1, &salt);
        let mut expected = Vec::new();
        expected.extend_from_slice(&ctx);
        expected.extend_from_slice(&0u32.to_le_bytes());
        expected.extend_from_slice(&salt);
        assert_eq!(s0, blake3_domain(DOMAIN_CONTEXT, &expected));
        assert_ne!(s0, s1);
        assert_ne!(s0, compute_context_secret(&[0xCCu8; 32], 0, &salt));
        assert_ne!(s0, compute_context_secret(&ctx, 0, &[0xDDu8; 32]));
        assert_eq!(DOMAIN_CONTEXT, b"scruple-ecash-context-v1");
    }
}
