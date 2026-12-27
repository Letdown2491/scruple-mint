use serde::{Deserialize, Serialize};

use crate::crypto::{Hash32, HintTag};
use crate::locks::{LockAuthorization, LOCK_TAG_HTLC, LOCK_TAG_P2PK};
use crate::params::Network;
use crate::serde_hex::{
    hex16, hex16_vec, hex32, hex32_vec, hex83, hex_bytes, opt_hex176, opt_hex32, opt_hex32_vec,
    opt_hex83,
};
use crate::sqisign::{PK_LEN, SIG_LEN};

/// Immutable cryptographic identity + mutable endpoint metadata of a federation guardian.
///
/// Per SIP-0002 v1.1 §5.1, `federation_id` commits strictly to
/// `u32_le(mldsa65_pk.len()) || mldsa65_pk || cold_master_pk (83 B) || hot_master_pk (83 B)`,
/// excluding mutable `url` and `name` so operators can rotate domains cleanly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianDescriptor {
    pub guardian_id: u8,
    pub name: String,
    pub url: String,
    #[serde(with = "hex_bytes")]
    pub mldsa65_pk: Vec<u8>,
    #[serde(with = "hex83")]
    pub cold_master_pk: [u8; PK_LEN],
    #[serde(with = "hex83")]
    pub hot_master_pk: [u8; PK_LEN],
}

impl GuardianDescriptor {
    /// Canonical byte encoding hashed into `federation_id` per SIP-0002 v1.1 §5.1.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.mldsa65_pk.len() + PK_LEN * 2);
        out.extend_from_slice(&(self.mldsa65_pk.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.mldsa65_pk);
        out.extend_from_slice(&self.cold_master_pk);
        out.extend_from_slice(&self.hot_master_pk);
        out
    }

    /// Stream canonical descriptor bytes directly into a BLAKE3 hasher without heap allocation.
    pub(crate) fn update_canonical_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&(self.mldsa65_pk.len() as u32).to_le_bytes());
        hasher.update(&self.mldsa65_pk);
        hasher.update(&self.cold_master_pk);
        hasher.update(&self.hot_master_pk);
    }
}

/// Custody architecture mode advertised in `GET /v1/info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustodyMode {
    FederatedXsl2Tiered,
    #[serde(alias = "single_xsl1")]
    SingleNodeDev,
}

/// Hot/Cold `xsl2:` multisig vault configuration & outflow rate limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyConfig {
    pub mode: CustodyMode,
    pub threshold: u8,
    pub guardians_total: u8,
    pub guardians: Vec<GuardianDescriptor>,
    /// Public Cold Reserve `xsl2:` Bech32m vault addresses (`xsl1z...`/`txsl1z...`/`dxsl1z...`).
    pub cold_vault_addrs: Vec<String>,
    /// Public Hot Payout Pool `xsl2:` Bech32m vault addresses.
    pub hot_pool_addrs: Vec<String>,
    pub hot_pool_cap_grains: u64,
    pub hot_hourly_rate_limit_grains: u64,
    pub hot_daily_rate_limit_grains: u64,
    pub hot_refill_threshold_grains: u64,
}

/// Lifecycle state of a federation commitment Merkle tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TreeState {
    Active,
    Retired,
    Pruned,
}

/// Summary metadata for a retired (still spendable until `sunset_unix`) commitment tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetiredTreeInfo {
    pub tree_id: u32,
    #[serde(with = "hex32")]
    pub final_root: Hash32,
    pub leaf_count: u32,
    pub retired_at_epoch: u64,
    pub sunset_unix: u64,
}

/// Federation tree registry snapshot returned in `GET /v1/info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreesInfo {
    pub active_tree_id: u32,
    pub retired_trees: Vec<RetiredTreeInfo>,
}

/// Fee schedule advertised in `GET /v1/info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeePolicy {
    pub swap_fee_grains: u64,
    pub min_melt_fee_reserve_grains: u64,
}

/// Transaction and proof limits advertised in `GET /v1/info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintLimits {
    pub min_mint_grains: u64,
    pub max_mint_grains: u64,
    pub min_melt_grains: u64,
    pub max_melt_grains: u64,
    pub max_stark_proof_bytes: usize,
    /// Optional soft cap on total federation deposits / liabilities in grains (`None` = unlimited).
    /// Checked at mint-quote creation time; late payments and overpayments are still credited so
    /// arrived L1 coins are never stranded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_total_deposits_grains: Option<u64>,
}

/// Scruple L1 confirmation, batching, timeout, and late-deposit monitoring policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1Policy {
    pub standard_confirmations: u64,
    pub fast_confirmations: Option<u64>,
    pub fast_mint_max_grains: u64,
    pub melt_batch_interval_secs: u64,
    pub melt_timeout_secs: u64,
    pub late_deposit_monitor_secs: u64,
}

/// Operational status of a federation (`ACTIVE` or `MIGRATING` during guardian rotation grace).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FederationStatus {
    Active,
    Migrating,
}

/// Response payload for `GET /v1/info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederationInfo {
    #[serde(with = "hex32")]
    pub federation_id: Hash32,
    pub network: Network,
    pub suite_id: u8,
    pub status: FederationStatus,
    #[serde(default, with = "opt_hex32")]
    pub migration_target_fed_id: Option<Hash32>,
    #[serde(default)]
    pub migration_deadline_unix: Option<u64>,
    pub custody: CustodyConfig,
    pub trees: TreesInfo,
    pub fees: FeePolicy,
    pub limits: MintLimits,
    pub l1_policy: L1Policy,
    pub epoch_id: u64,
    pub epoch_timestamp: u64,
    /// Latest committed BFT `epoch_seq`. Operators use it to pick a short `--max-epoch-seq`
    /// for governance certificates while `serve` holds the database lock. Single-node
    /// federations never run BFT rounds, so they report `0`; it is absent only on databases
    /// created before BFT replica state existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bft_epoch_seq: Option<u64>,
    /// Supported conditional lock descriptor wire tags (SIP-0002 §6.1).
    /// Absent or empty on older mints, which implicitly support `[LOCK_TAG_P2PK, LOCK_TAG_HTLC]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_lock_tags: Vec<u8>,
    /// Whether this federation records claimed HTLC preimages (`0x02`/`0x03`) and discloses them
    /// via `POST /v1/checkstate` `preimages` (SIP-0002 §6.1, §6.5).
    /// Absent (`false`) on older mints deployed prior to HTLC preimage disclosure.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub htlc_preimage_disclosure: bool,
}

/// Return the canonical sorted, deduplicated list of supported conditional lock descriptor wire
/// tags advertised by a federation (SIP-0002 §6.1).
///
/// Older mints that omit `supported_lock_tags` (empty slice) implicitly support only
/// `[LOCK_TAG_P2PK, LOCK_TAG_HTLC]` (`[0x01, 0x02]`).
pub fn effective_supported_lock_tags(tags: &[u8]) -> Vec<u8> {
    if tags.is_empty() {
        vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]
    } else {
        let mut normalized = tags.to_vec();
        normalized.sort_unstable();
        normalized.dedup();
        normalized
    }
}

impl FederationInfo {
    /// Return the canonical sorted, deduplicated list of supported conditional lock descriptor
    /// wire tags for this federation (normalizing an omitted/empty `supported_lock_tags` from
    /// older mints to `[LOCK_TAG_P2PK, LOCK_TAG_HTLC]`).
    pub fn effective_supported_lock_tags(&self) -> Vec<u8> {
        effective_supported_lock_tags(&self.supported_lock_tags)
    }

    /// Return whether this federation advertises support for conditional lock descriptor `tag`.
    ///
    /// Older mints that omit `supported_lock_tags` (empty vector) implicitly support only
    /// [`LOCK_TAG_P2PK`] (`0x01`) and [`LOCK_TAG_HTLC`] (`0x02`).
    pub fn supports_lock_tag(&self, tag: u8) -> bool {
        self.effective_supported_lock_tags().contains(&tag)
    }
}

/// Guardian BFT attestation signature (NIST FIPS-204 ML-DSA-65).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianSignature {
    pub guardian_id: u8,
    #[serde(with = "hex_bytes")]
    pub signature: Vec<u8>,
}

/// Response for `GET /v1/merkle/root/{tree_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleRootResponse {
    pub tree_id: u32,
    pub state: TreeState,
    pub leaf_count: u32,
    #[serde(with = "hex32")]
    pub anchor_root: Hash32,
    pub epoch_id: u64,
    pub epoch_timestamp: u64,
    pub guardian_sigs: Vec<GuardianSignature>,
}

/// Response for `GET /v1/merkle/subtree/{tree_id}/{bucket_index}` (normative privacy sync).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleSubtreeResponse {
    pub tree_id: u32,
    pub bucket_index: u32,
    pub bucket_height: u8,
    #[serde(with = "hex32_vec")]
    pub leaves: Vec<Hash32>,
    #[serde(with = "hex32_vec")]
    pub upper_siblings: Vec<Hash32>,
    #[serde(with = "hex32")]
    pub anchor_root: Hash32,
    pub epoch_id: u64,
    pub epoch_timestamp: u64,
    pub guardian_sigs: Vec<GuardianSignature>,
}

/// Response for `GET /v1/merkle/path/{tree_id}/{leaf_index}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerklePathResponse {
    pub tree_id: u32,
    pub leaf_index: u32,
    #[serde(with = "hex32_vec")]
    pub siblings: Vec<Hash32>,
    #[serde(with = "hex32")]
    pub anchor_root: Hash32,
    pub epoch_id: u64,
    pub epoch_timestamp: u64,
    pub guardian_sigs: Vec<GuardianSignature>,
}

/// Encrypted ChaCha20-Poly1305 recovery hint envelope attached to mint/swap/melt outputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryHintEnvelope {
    #[serde(with = "hex16")]
    pub tag: HintTag,
    #[serde(with = "hex_bytes")]
    pub ciphertext: Vec<u8>,
}

/// Alias for [`RecoveryHintEnvelope`].
pub type RecoveryHint = RecoveryHintEnvelope;

// --- Minting API types (§6.2) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MintQuoteState {
    Unpaid,
    SeenMempool,
    Paid,
    Issued,
    Expired,
    DoubleSpendDetected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintQuoteRequest {
    pub amount_grains: u64,
    /// 83-byte SQIsign Round-3 Level 1 public key binding ownership of this deposit quote
    /// (and any supplemental quotes created for deposits to the same address).
    #[serde(with = "hex83")]
    pub claim_pubkey: [u8; PK_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintQuote {
    pub quote_id: String,
    pub address: String,
    pub amount_grains: u64,
    pub credited_grains: u64,
    pub confirmations: u64,
    pub required_confirmations: u64,
    pub state: MintQuoteState,
    pub expiry_unix: u64,
    pub monitor_until_unix: u64,
    #[serde(default, with = "opt_hex32")]
    pub l1_txid: Option<Hash32>,
    /// Owner's 83-byte SQIsign Round-3 Level 1 claim public key committed inside the v2 guardian
    /// quorum attestation (`None` only for legacy pre-owner-binding quotes).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_hex83")]
    pub claim_pubkey: Option<[u8; PK_LEN]>,
    /// ML-DSA-65 guardian quorum signatures over `compute_mint_quote_attestation_digest_for` (C7).
    #[serde(default)]
    pub guardian_sigs: Vec<GuardianSignature>,
    /// Supplemental `PAID` quote IDs created when additional L1 deposits confirm to this quote's
    /// address after the original quote was already `ISSUED` (or exceeded `max_mint_grains`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_quote_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintOutputSpec {
    pub amount: u64,
    #[serde(with = "hex32")]
    pub lock_hash: Hash32,
    #[serde(with = "hex32")]
    pub note_id: Hash32,
    #[serde(default)]
    pub recovery_hint: Option<RecoveryHintEnvelope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintRequest {
    pub quote_id: String,
    pub tree_id: u32,
    pub outputs: Vec<MintOutputSpec>,
    /// 176-byte SQIsign Round-3 Level 1 signature from the quote's bound `claim_pubkey` over
    /// `compute_mint_claim_digest(fed_id, quote_id, tree_id, credited_grains, outputs)`.
    /// Required for all live `POST /v1/mint/xsl` requests (`None` is rejected with HTTP 401
    /// and retained only for deserializing historical pre-patch BFT log entries).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_hex176")]
    pub claim_sig: Option<[u8; SIG_LEN]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintResponse {
    pub quote_id: String,
    pub tree_id: u32,
    pub leaf_indices: Vec<u32>,
    #[serde(with = "hex32")]
    pub new_root: Hash32,
    pub epoch_id: u64,
    pub epoch_timestamp: u64,
    pub guardian_sigs: Vec<GuardianSignature>,
}

// --- Swapping API types (§6.3) ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapRequest {
    pub request_id: String,
    pub in_tree_id: u32,
    pub out_tree_id: u32,
    #[serde(with = "hex32")]
    pub anchor_root: Hash32,
    #[serde(with = "hex32_vec")]
    pub nullifiers: Vec<Hash32>,
    #[serde(with = "hex32_vec")]
    pub out_commitments: Vec<Hash32>,
    #[serde(with = "hex32_vec")]
    pub in_lock_hashes: Vec<Hash32>,
    pub fee: u64,
    #[serde(with = "hex32")]
    pub bind_digest: Hash32,
    pub stark_proof_b64: String,
    #[serde(default)]
    pub lock_witnesses: Vec<LockAuthorization>,
    #[serde(default)]
    pub recovery_hints: Vec<RecoveryHintEnvelope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapResponse {
    pub request_id: String,
    pub out_tree_id: u32,
    pub leaf_indices: Vec<u32>,
    #[serde(with = "hex32")]
    pub new_root: Hash32,
    pub epoch_id: u64,
    pub epoch_timestamp: u64,
    pub guardian_sigs: Vec<GuardianSignature>,
}

// --- Melting API types (§6.4) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MeltSpeed {
    Batched,
    Immediate,
}

/// Normative SIP-0002 v1.1 confirmation-atomic melt state machine (§6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MeltState {
    Unpaid,
    Pending,
    AwaitingRefill,
    Broadcast,
    Confirmed,
    Refunded,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeltQuoteRequest {
    pub address: String,
    pub amount_grains: u64,
    pub speed: MeltSpeed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeltQuote {
    pub quote_id: String,
    pub address: String,
    pub amount_grains: u64,
    pub fee_reserve_grains: u64,
    pub speed: MeltSpeed,
    pub state: MeltState,
    pub expiry_unix: u64,
    #[serde(default, with = "opt_hex32")]
    pub l1_txid: Option<Hash32>,
    pub confirmations: u64,
    pub required_confirmations: u64,
    #[serde(default)]
    pub change_leaf_indices: Vec<u32>,
    #[serde(default)]
    pub refund_leaf_index: Option<u32>,
    #[serde(default)]
    pub guardian_sigs: Vec<GuardianSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeltRequest {
    pub request_id: String,
    pub quote_id: String,
    pub in_tree_id: u32,
    pub out_tree_id: u32,
    #[serde(with = "hex32")]
    pub anchor_root: Hash32,
    #[serde(with = "hex32_vec")]
    pub nullifiers: Vec<Hash32>,
    #[serde(with = "hex32_vec")]
    pub out_commitments: Vec<Hash32>,
    #[serde(with = "hex32_vec")]
    pub in_lock_hashes: Vec<Hash32>,
    pub fee: u64,
    #[serde(with = "hex32")]
    pub bind_digest: Hash32,
    pub stark_proof_b64: String,
    #[serde(default)]
    pub lock_witnesses: Vec<LockAuthorization>,
    #[serde(default, with = "opt_hex32")]
    pub refund_note_id: Option<Hash32>,
    #[serde(default, with = "opt_hex32")]
    pub refund_lock_hash: Option<Hash32>,
    #[serde(default)]
    pub recovery_hints: Vec<RecoveryHintEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refund_recovery_hint: Option<RecoveryHintEnvelope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeltResponse {
    pub request_id: String,
    pub quote_id: String,
    pub state: MeltState,
    #[serde(default, with = "opt_hex32")]
    pub l1_txid: Option<Hash32>,
    pub confirmations: u64,
    pub required_confirmations: u64,
    #[serde(default)]
    pub change_leaf_indices: Vec<u32>,
    #[serde(default)]
    pub refund_leaf_index: Option<u32>,
    pub epoch_id: u64,
    pub epoch_timestamp: u64,
    pub guardian_sigs: Vec<GuardianSignature>,
}

// --- Nullifier Check & Seed Recovery API types (§6.5) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NullifierState {
    Unspent,
    Pending,
    Spent,
    Pruned,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckStateRequest {
    pub tree_id: u32,
    #[serde(with = "hex32_vec")]
    pub nullifiers: Vec<Hash32>,
}

fn should_skip_preimages(preimages: &[Option<Hash32>]) -> bool {
    preimages.is_empty() || preimages.iter().all(Option::is_none)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckStateResponse {
    pub tree_id: u32,
    pub states: Vec<NullifierState>,
    /// Optional 32-byte HTLC claim preimages aligned index-for-index with `states` (SIP-0002 §6.5).
    ///
    /// Populated only for `SPENT` notes spent via an HTLC `Claim` witness (`0x02` BLAKE3 or `0x03`
    /// SHA-256). Omitted completely from JSON whenever no nullifier in the batch has a recorded
    /// preimage, preserving zero overhead on standard bearer queries and backward compatibility.
    #[serde(
        default,
        skip_serializing_if = "should_skip_preimages",
        with = "opt_hex32_vec"
    )]
    pub preimages: Vec<Option<Hash32>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreRequest {
    #[serde(with = "hex16_vec")]
    pub hint_tags: Vec<HintTag>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreHintEntry {
    #[serde(with = "hex16")]
    pub tag: HintTag,
    pub tree_id: u32,
    pub leaf_index: u32,
    #[serde(with = "hex_bytes")]
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreResponse {
    pub hints: Vec<RestoreHintEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{DUST_FLOOR, MAX_STARK_PROOF_BYTES, SUITE_PQ_STARK_BLAKE3};

    #[test]
    fn protocol_types_serialize_and_deserialize_cleanly() {
        let info = FederationInfo {
            federation_id: [0x11; 32],
            network: Network::Testnet,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            status: FederationStatus::Active,
            migration_target_fed_id: None,
            migration_deadline_unix: None,
            custody: CustodyConfig {
                mode: CustodyMode::FederatedXsl2Tiered,
                threshold: 3,
                guardians_total: 4,
                guardians: vec![GuardianDescriptor {
                    guardian_id: 0,
                    name: "g0".into(),
                    url: "https://g0.testnet.scruple.money".into(),
                    mldsa65_pk: vec![0xaa; 32],
                    cold_master_pk: [0xbb; PK_LEN],
                    hot_master_pk: [0xcc; PK_LEN],
                }],
                cold_vault_addrs: vec!["txsl1z...".into()],
                hot_pool_addrs: vec!["txsl1z...".into()],
                hot_pool_cap_grains: 50_000_000_000,
                hot_hourly_rate_limit_grains: 5_000_000_000,
                hot_daily_rate_limit_grains: 25_000_000_000,
                hot_refill_threshold_grains: 10_000_000_000,
            },
            trees: TreesInfo {
                active_tree_id: 1,
                retired_trees: vec![RetiredTreeInfo {
                    tree_id: 0,
                    final_root: [0x22; 32],
                    leaf_count: 201_326_592,
                    retired_at_epoch: 1000,
                    sunset_unix: 1_830_000_000,
                }],
            },
            fees: FeePolicy {
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 500,
            },
            limits: MintLimits {
                min_mint_grains: DUST_FLOOR,
                max_mint_grains: 100_000_000_000,
                min_melt_grains: DUST_FLOOR,
                max_melt_grains: 50_000_000_000,
                max_stark_proof_bytes: MAX_STARK_PROOF_BYTES,
                max_total_deposits_grains: Some(500_000_000_000),
            },
            l1_policy: L1Policy {
                standard_confirmations: 6,
                fast_confirmations: Some(2),
                fast_mint_max_grains: 100_000_000,
                melt_batch_interval_secs: 120,
                melt_timeout_secs: 86_400,
                late_deposit_monitor_secs: 2_592_000,
            },
            epoch_id: 1001,
            epoch_timestamp: 1_800_000_000,
            bft_epoch_seq: None,
            supported_lock_tags: vec![],
            htlc_preimage_disclosure: false,
        };

        let json = serde_json::to_string(&info).unwrap();
        let parsed: FederationInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, info);
        // bft_epoch_seq, supported_lock_tags, and htlc_preimage_disclosure are omitted when absent/empty/false and round-trip cleanly.
        assert!(!json.contains("bft_epoch_seq"));
        assert!(!json.contains("supported_lock_tags"));
        assert!(!json.contains("htlc_preimage_disclosure"));
        assert!(!parsed.htlc_preimage_disclosure);
        // Backward compatibility: older mints omitting supported_lock_tags implicitly support [0x01, 0x02] only.
        assert!(parsed.supported_lock_tags.is_empty());
        assert_eq!(
            parsed.effective_supported_lock_tags(),
            vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]
        );
        assert_eq!(
            effective_supported_lock_tags(&[]),
            vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]
        );
        assert_eq!(
            effective_supported_lock_tags(&[
                crate::locks::LOCK_TAG_HTLC_SHA256,
                LOCK_TAG_P2PK,
                LOCK_TAG_HTLC,
                LOCK_TAG_P2PK,
                crate::locks::LOCK_TAG_HTLC_SHA256,
            ]),
            vec![
                LOCK_TAG_P2PK,
                LOCK_TAG_HTLC,
                crate::locks::LOCK_TAG_HTLC_SHA256,
            ]
        );
        assert!(parsed.supports_lock_tag(LOCK_TAG_P2PK));
        assert!(parsed.supports_lock_tag(LOCK_TAG_HTLC));
        assert!(!parsed.supports_lock_tag(crate::locks::LOCK_TAG_HTLC_SHA256));
        assert!(!parsed.supports_lock_tag(0x04));

        // Explicit [1, 2] disables 0x03.
        let with_legacy_tags = FederationInfo {
            supported_lock_tags: vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC],
            ..info.clone()
        };
        let legacy_json = serde_json::to_string(&with_legacy_tags).unwrap();
        assert!(legacy_json.contains("\"supported_lock_tags\":[1,2]"));
        let parsed_legacy: FederationInfo = serde_json::from_str(&legacy_json).unwrap();
        assert_eq!(
            parsed_legacy.effective_supported_lock_tags(),
            vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]
        );
        assert!(parsed_legacy.supports_lock_tag(LOCK_TAG_P2PK));
        assert!(parsed_legacy.supports_lock_tag(LOCK_TAG_HTLC));
        assert!(!parsed_legacy.supports_lock_tag(crate::locks::LOCK_TAG_HTLC_SHA256));

        // Unsorted / duplicate explicit tags normalize canonically.
        let with_unsorted_tags = FederationInfo {
            supported_lock_tags: vec![
                crate::locks::LOCK_TAG_HTLC_SHA256,
                LOCK_TAG_HTLC,
                LOCK_TAG_P2PK,
                LOCK_TAG_HTLC,
            ],
            ..info.clone()
        };
        assert_eq!(
            with_unsorted_tags.effective_supported_lock_tags(),
            vec![
                LOCK_TAG_P2PK,
                LOCK_TAG_HTLC,
                crate::locks::LOCK_TAG_HTLC_SHA256,
            ]
        );
        assert!(with_unsorted_tags.supports_lock_tag(crate::locks::LOCK_TAG_HTLC_SHA256));

        // Explicit [1, 2, 3] advertises 0x03.
        let with_sha256_tags = FederationInfo {
            supported_lock_tags: vec![
                LOCK_TAG_P2PK,
                LOCK_TAG_HTLC,
                crate::locks::LOCK_TAG_HTLC_SHA256,
            ],
            ..info.clone()
        };
        let sha_json = serde_json::to_string(&with_sha256_tags).unwrap();
        assert!(sha_json.contains("\"supported_lock_tags\":[1,2,3]"));
        let parsed_sha: FederationInfo = serde_json::from_str(&sha_json).unwrap();
        assert_eq!(
            parsed_sha.effective_supported_lock_tags(),
            vec![
                LOCK_TAG_P2PK,
                LOCK_TAG_HTLC,
                crate::locks::LOCK_TAG_HTLC_SHA256,
            ]
        );
        assert!(parsed_sha.supports_lock_tag(LOCK_TAG_P2PK));
        assert!(parsed_sha.supports_lock_tag(LOCK_TAG_HTLC));
        assert!(parsed_sha.supports_lock_tag(crate::locks::LOCK_TAG_HTLC_SHA256));
        assert!(!parsed_sha.supports_lock_tag(0x04));

        let with_seq = FederationInfo {
            bft_epoch_seq: Some(48_211),
            htlc_preimage_disclosure: true,
            ..info.clone()
        };
        let json_seq = serde_json::to_string(&with_seq).unwrap();
        assert!(json_seq.contains("\"bft_epoch_seq\":48211"));
        assert!(json_seq.contains("\"htlc_preimage_disclosure\":true"));
        let parsed_seq: FederationInfo = serde_json::from_str(&json_seq).unwrap();
        assert_eq!(parsed_seq, with_seq);
        assert!(parsed_seq.htlc_preimage_disclosure);

        let swap = SwapRequest {
            request_id: "req_123".into(),
            in_tree_id: 0,
            out_tree_id: 1,
            anchor_root: [0x33; 32],
            nullifiers: vec![[0x44; 32]],
            out_commitments: vec![[0x55; 32]],
            in_lock_hashes: vec![[0x00; 32]],
            fee: 1,
            bind_digest: [0x66; 32],
            stark_proof_b64: "AAAA".into(),
            lock_witnesses: vec![],
            recovery_hints: vec![RecoveryHintEnvelope {
                tag: [0x77; 16],
                ciphertext: vec![0x88; 56],
            }],
        };
        let swap_json = serde_json::to_string(&swap).unwrap();
        assert_eq!(
            serde_json::from_str::<SwapRequest>(&swap_json).unwrap(),
            swap
        );

        for state in [
            MeltState::Unpaid,
            MeltState::Pending,
            MeltState::AwaitingRefill,
            MeltState::Broadcast,
            MeltState::Confirmed,
            MeltState::Refunded,
            MeltState::Expired,
        ] {
            let s = serde_json::to_string(&state).unwrap();
            assert_eq!(serde_json::from_str::<MeltState>(&s).unwrap(), state);
        }

        // CheckStateResponse omits `preimages` when empty or all None (backward-compatible).
        let cs_empty = CheckStateResponse {
            tree_id: 0,
            states: vec![NullifierState::Unspent, NullifierState::Spent],
            preimages: Vec::new(),
        };
        let cs_empty_json = serde_json::to_string(&cs_empty).unwrap();
        assert!(!cs_empty_json.contains("preimages"));
        assert_eq!(
            serde_json::from_str::<CheckStateResponse>(&cs_empty_json).unwrap(),
            cs_empty
        );

        let cs_all_none = CheckStateResponse {
            tree_id: 0,
            states: vec![NullifierState::Unspent, NullifierState::Spent],
            preimages: vec![None, None],
        };
        let cs_all_none_json = serde_json::to_string(&cs_all_none).unwrap();
        assert!(!cs_all_none_json.contains("preimages"));
        assert_eq!(
            serde_json::from_str::<CheckStateResponse>(&cs_all_none_json).unwrap(),
            cs_empty
        );

        // Legacy response without `preimages` deserializes cleanly.
        let cs_legacy: CheckStateResponse =
            serde_json::from_str(r#"{"tree_id":1,"states":["SPENT","UNSPENT"]}"#).unwrap();
        assert_eq!(cs_legacy.tree_id, 1);
        assert_eq!(
            cs_legacy.states,
            vec![NullifierState::Spent, NullifierState::Unspent]
        );
        assert!(cs_legacy.preimages.is_empty());

        // Non-empty `preimages` round-trips null / 64-hex entries aligned with `states`.
        let preimage = [0xABu8; 32];
        let cs_with_preimage = CheckStateResponse {
            tree_id: 2,
            states: vec![
                NullifierState::Unspent,
                NullifierState::Spent,
                NullifierState::Spent,
            ],
            preimages: vec![None, Some(preimage), None],
        };
        let cs_json = serde_json::to_string(&cs_with_preimage).unwrap();
        assert!(cs_json.contains(&format!("[null,\"{}\",null]", hex::encode(preimage))));
        assert_eq!(
            serde_json::from_str::<CheckStateResponse>(&cs_json).unwrap(),
            cs_with_preimage
        );
    }
}
