//! 100% ACID persistence layer backed by pure-Rust `redb` per SIP-0002 v1.1 §5.3.
//!
//! All state transitions execute inside a single `redb::WriteTransaction`, guaranteeing
//! crash-atomic updates across Merkle tree nodes, nullifier partitions, deposits, melts,
//! idempotency caches, recovery hints, and Hot/Cold vault UTXOs.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use redb::backends::InMemoryBackend;
use redb::{
    Database, Key, ReadableTable, ReadableTableMetadata, TableDefinition, Value, WriteTransaction,
};
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};

use scruple_cash_core::serde_hex::{hex32, opt_hex83};
use scruple_cash_core::{
    empty_roots, merkle_leaf_hash, merkle_node_hash, FederationStatus, GuardianSignature, Hash32,
    HintTag, MeltSpeed, MeltState, MintQuote, MintQuoteState, MintResponse, NullifierState,
    RecoveryHintEnvelope, RestoreHintEntry, RetiredTreeInfo, SwapResponse, TreeState,
    MAX_TREE_LEAVES, PK_LEN, ROLLING_ROOT_WINDOW, TREE_DEPTH,
};

use crate::distributed::{b64_bytes, BftAction, BftLogEntry, BftReplicaState};
use crate::error::{FedError, FedResult};
use crate::l1_tx::{MultisigDescriptor, OutPoint, PartialInput, Transaction};
use crate::vault::{IsolatedHotSigner, VaultTier, VaultUtxoRecord};

// --- Normative SIP-0002 `redb` Table Definitions ---

pub const EPOCHS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("EPOCHS_TABLE");
pub const FED_DEPOSITS_TABLE: TableDefinition<&str, &[u8]> =
    TableDefinition::new("FED_DEPOSITS_TABLE");
/// Time-ordered secondary index `(expiry_unix, quote_id) -> ()` tracking only `Unpaid | SeenMempool`
/// deposit quotes so `AdvanceClock` expiry runs in `O(expired)` and active-quote cap checks run in
/// `O(active)` without decoding historical quotes.
pub const UNPAID_DEPOSIT_EXPIRY_TABLE: TableDefinition<(u64, &str), ()> =
    TableDefinition::new("UNPAID_DEPOSIT_EXPIRY_TABLE");
/// Secondary index of `Paid` (confirmed on L1, not yet issued) deposit quotes:
/// `quote_id -> credited_grains`. Maintained by `write_deposit_in_wtx` so the total deposit cap
/// never has to scan all deposit history.
pub const PAID_UNISSUED_DEPOSITS_TABLE: TableDefinition<&str, u64> =
    TableDefinition::new("PAID_UNISSUED_DEPOSITS_TABLE");
pub const MERKLE_TREES_TABLE: TableDefinition<(u32, u8, u32), [u8; 32]> =
    TableDefinition::new("MERKLE_TREES_TABLE");
pub const MERKLE_TREE_META_TABLE: TableDefinition<u32, &[u8]> =
    TableDefinition::new("MERKLE_TREE_META_TABLE");
pub const SPENT_NULLIFIERS_TABLE: TableDefinition<(u32, &[u8]), u64> =
    TableDefinition::new("SPENT_NULLIFIERS_TABLE");
/// Sparse table mapping `(tree_id, spent_nullifier_32) -> htlc_preimage_32` for `SPENT` notes
/// unlocked via an HTLC `Claim` witness (`0x02` BLAKE3 or `0x03` SHA-256) per SIP-0002 §6.5.
/// Pruned atomically alongside `SPENT_NULLIFIERS_TABLE` when a retired tree sunsets.
pub const HTLC_PREIMAGES_TABLE: TableDefinition<(u32, &[u8]), [u8; 32]> =
    TableDefinition::new("HTLC_PREIMAGES_TABLE");
pub const PENDING_NULLIFIERS_TABLE: TableDefinition<(u32, &[u8]), &str> =
    TableDefinition::new("PENDING_NULLIFIERS_TABLE");
pub const MELTS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("MELTS_TABLE");
/// Time-ordered secondary index `(expiry_unix, quote_id) -> ()` tracking only `Unpaid` melt quotes
/// so `AdvanceClock` expiry runs in `O(expired)` and active-quote cap checks run in `O(active)`.
pub const UNPAID_MELT_EXPIRY_TABLE: TableDefinition<(u64, &str), ()> =
    TableDefinition::new("UNPAID_MELT_EXPIRY_TABLE");
pub const SWAP_IDEMPOTENCY_TABLE: TableDefinition<&str, &[u8]> =
    TableDefinition::new("SWAP_IDEMPOTENCY_TABLE");
/// Time-ordered secondary index `(epoch_timestamp, request_id) -> in_tree_id(4B) || nf0(32B)`
/// enabling `O(expired)` TTL pruning of `SWAP_IDEMPOTENCY_TABLE` without scanning live entries.
pub const SWAP_IDEMPOTENCY_EXPIRY_TABLE: TableDefinition<(u64, &str), &[u8]> =
    TableDefinition::new("SWAP_IDEMPOTENCY_EXPIRY_TABLE");
pub const MELT_IDEMPOTENCY_TABLE: TableDefinition<&str, &[u8]> =
    TableDefinition::new("MELT_IDEMPOTENCY_TABLE");
pub const RECOVERY_HINTS_TABLE: TableDefinition<(u32, &[u8]), &[u8]> =
    TableDefinition::new("RECOVERY_HINTS_TABLE");
pub const VAULT_UTXOS_TABLE: TableDefinition<&str, &[u8]> =
    TableDefinition::new("VAULT_UTXOS_TABLE");
pub const FED_META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("FED_META_TABLE");
pub const BFT_LOG_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("BFT_LOG_TABLE");
pub const BFT_LOCK_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("BFT_LOCK_TABLE");
/// Tracks `(l1_txid_32 || u32_le(out_index))` -> `quote_id` so no L1 deposit output can ever be
/// credited to two different mint quotes (C2 defense-in-depth).
pub const CREDITED_DEPOSIT_OUTPOINTS_TABLE: TableDefinition<&[u8], &str> =
    TableDefinition::new("CREDITED_DEPOSIT_OUTPOINTS_TABLE");
/// Tracks committed `GovernanceCert::digest()` -> `committed_epoch_seq` so an operator governance
/// certificate can never be replayed on a subsequent epoch before `max_epoch_seq` (#9).
pub const USED_GOV_CERTS_TABLE: TableDefinition<&[u8; 32], u64> =
    TableDefinition::new("USED_GOV_CERTS_TABLE");

const META_KEY_STATE: &str = "federation_state";
const META_KEY_UNPAID_EXPIRY_IDX_V1: &str = "unpaid_expiry_idx_v1";
const META_KEY_PAID_UNISSUED_IDX_V1: &str = "paid_unissued_idx_v1";
const VAULT_KEY_HOT_SIGNER: &str = "signer:hot";
const BFT_LOCK_KEY: &str = "lock";
const IDEMPOTENCY_PTR_PREFIX: &[u8] = b"ptr:";

/// Number of recent `EPOCHS_TABLE` rows retained behind the latest epoch in addition to the
/// latest finalized quorum header for every active/retired Merkle tree.
pub const EPOCHS_TABLE_KEEP_TAIL: u64 = 64;

/// Maximum number of superseded `EPOCHS_TABLE` rows pruned inline during a single commit write
/// transaction. Bounds the first-commit scan on large pre-existing databases so consensus never
/// stalls under the commit lock; background maintenance (`prune_storage_maintenance`) and
/// `compact-db` drain any remaining backlog incrementally.
pub const EPOCHS_INLINE_PRUNE_LIMIT: usize = 64;

/// Default retention window for `BFT_LOG_TABLE` catch-up entries (7 days). Set to `0` to disable
/// rolling pruning (e.g. on an archive guardian).
///
/// Effective retention is `max(bft_log_retention_secs, bft_log_min_keep_epochs)`. Guardians offline
/// longer than the retention window (or freshly provisioned against a pruned cluster) cannot catch
/// up via `/internal/v1/bft/log` alone and must either restore their own `< retention`-old
/// `federation.redb` backup or sync from an archive guardian running `--bft-log-retention-secs 0`.
pub const DEFAULT_BFT_LOG_RETENTION_SECS: u64 = 7 * 86_400;

/// Minimum number of most recent `BFT_LOG_TABLE` epochs always retained regardless of age so
/// quiet testnets/devnets never prune recent catch-up history (active clusters are bounded by
/// `DEFAULT_BFT_LOG_RETENTION_SECS`, e.g. ~70k epochs at 10k/day).
pub const DEFAULT_BFT_LOG_MIN_KEEP_EPOCHS: u64 = 1_000;

/// Default retention window for `SWAP_IDEMPOTENCY_TABLE` receipts (14 days) so crashed wallets
/// running `resume_pending_send` have a generous recovery window while disk remains bounded.
pub const DEFAULT_SWAP_IDEMPOTENCY_RETENTION_SECS: u64 = 14 * 86_400;

/// Maximum rows deleted per table in a single background storage maintenance pass (bounds write
/// lock hold time on cheap VPS disks).
pub const DEFAULT_STORAGE_PRUNE_BATCH_LIMIT: usize = 500;

/// Summary returned by periodic storage retention pruning (`prune_storage_maintenance`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePruneReport {
    pub epochs_pruned: usize,
    pub bft_log_pruned: usize,
    pub swap_idempotency_pruned: usize,
}

/// Compact internal serde representation for `Vec<GuardianSignature>` in `redb` tables:
/// serializes ML-DSA-65 signatures as base64 (`{"g": id, "s": "<b64>"}`, ~33% smaller than hex)
/// while transparently deserializing legacy hex `GuardianSignature` rows on upgrade.
///
/// Note: one-way upgrade format — pre-upgrade binaries cannot decode newly written compact rows,
/// so rollback requires restoring a pre-upgrade `federation.redb` backup.
mod b64_guardian_sigs {
    use super::*;
    use serde::{Deserializer, Serializer};

    #[derive(Serialize)]
    struct CompactSigRef<'a> {
        g: u8,
        #[serde(with = "b64_bytes")]
        s: &'a [u8],
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum CompatSig {
        Compact {
            g: u8,
            #[serde(with = "b64_bytes")]
            s: Vec<u8>,
        },
        Legacy(GuardianSignature),
    }

    pub fn serialize<S: Serializer>(sigs: &[GuardianSignature], s: S) -> Result<S::Ok, S::Error> {
        let compact: Vec<CompactSigRef<'_>> = sigs
            .iter()
            .map(|gs| CompactSigRef {
                g: gs.guardian_id,
                s: gs.signature.as_slice(),
            })
            .collect();
        compact.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Vec<GuardianSignature>, D::Error> {
        let items = Vec::<CompatSig>::deserialize(d)?;
        Ok(items
            .into_iter()
            .map(|item| match item {
                CompatSig::Compact { g, s } => GuardianSignature {
                    guardian_id: g,
                    signature: s,
                },
                CompatSig::Legacy(gs) => gs,
            })
            .collect())
    }
}

/// Compact on-disk `SwapResponse` encoding using base64 ML-DSA-65 signatures inside `redb`.
///
/// Keeps `new_root` as `hex32` to match `SwapResponse::new_root` so legacy `StoredSwapIdempotency`
/// rows deserialize transparently after upgrade.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CompactSwapResponse {
    request_id: String,
    out_tree_id: u32,
    leaf_indices: Vec<u32>,
    #[serde(with = "hex32")]
    new_root: Hash32,
    epoch_id: u64,
    epoch_timestamp: u64,
    #[serde(with = "b64_guardian_sigs")]
    guardian_sigs: Vec<GuardianSignature>,
}

impl From<&SwapResponse> for CompactSwapResponse {
    fn from(r: &SwapResponse) -> Self {
        Self {
            request_id: r.request_id.clone(),
            out_tree_id: r.out_tree_id,
            leaf_indices: r.leaf_indices.clone(),
            new_root: r.new_root,
            epoch_id: r.epoch_id,
            epoch_timestamp: r.epoch_timestamp,
            guardian_sigs: r.guardian_sigs.clone(),
        }
    }
}

impl From<CompactSwapResponse> for SwapResponse {
    fn from(c: CompactSwapResponse) -> Self {
        Self {
            request_id: c.request_id,
            out_tree_id: c.out_tree_id,
            leaf_indices: c.leaf_indices,
            new_root: c.new_root,
            epoch_id: c.epoch_id,
            epoch_timestamp: c.epoch_timestamp,
            guardian_sigs: c.guardian_sigs,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CompactStoredSwapIdempotency {
    request_hash: Hash32,
    response: CompactSwapResponse,
}

/// Persisted global federation counters, active tree pointer, consensus clock, and solvency state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredFederationState {
    pub federation_id: Hash32,
    pub status: FederationStatus,
    pub migration_target_fed_id: Option<Hash32>,
    pub migration_deadline_unix: Option<u64>,
    pub active_tree_id: u32,
    pub epoch_id: u64,
    pub epoch_timestamp: u64,
    pub next_cold_index: u32,
    pub next_hot_index: u32,
    pub next_quote_seq: u64,
    pub next_batch_seq: u64,
    pub total_minted_grains: u64,
    pub total_confirmed_melted_grains: u64,
    pub total_swap_fees_grains: u64,
    pub fee_reserve_grains: u64,
    pub fast_confirmations_paused: bool,
}

/// Persisted BFT epoch checkpoint header with ML-DSA-65 quorum signatures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredEpochHeader {
    pub epoch_id: u64,
    pub epoch_timestamp: u64,
    pub active_tree_id: u32,
    pub tree_id: u32,
    pub leaf_count: u32,
    pub anchor_root: Hash32,
    #[serde(with = "b64_guardian_sigs")]
    pub guardian_sigs: Vec<GuardianSignature>,
}

/// Persisted metadata and rolling 4,096-root validity cache for a single `tree_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredTreeMeta {
    pub tree_id: u32,
    pub state: TreeState,
    pub leaf_count: u32,
    pub current_root: Hash32,
    pub final_root: Option<Hash32>,
    pub created_at_epoch: u64,
    pub retired_at_epoch: Option<u64>,
    pub sunset_unix: Option<u64>,
    pub rolling_roots: VecDeque<Hash32>,
}

impl StoredTreeMeta {
    pub fn new_active(tree_id: u32, created_at_epoch: u64) -> Self {
        let initial_root = empty_roots()[TREE_DEPTH];
        let mut rolling = VecDeque::with_capacity(64);
        rolling.push_back(initial_root);
        Self {
            tree_id,
            state: TreeState::Active,
            leaf_count: 0,
            current_root: initial_root,
            final_root: None,
            created_at_epoch,
            retired_at_epoch: None,
            sunset_unix: None,
            rolling_roots: rolling,
        }
    }

    pub fn push_root(&mut self, root: Hash32) {
        self.current_root = root;
        if self.rolling_roots.back() != Some(&root) {
            if self.rolling_roots.len() >= ROLLING_ROOT_WINDOW {
                self.rolling_roots.pop_front();
            }
            self.rolling_roots.push_back(root);
        }
    }

    pub fn is_valid_anchor_root(&self, anchor_root: &Hash32) -> bool {
        match self.state {
            TreeState::Active => self.rolling_roots.iter().any(|r| r == anchor_root),
            TreeState::Retired => self
                .final_root
                .map(|r| &r == anchor_root)
                .unwrap_or_else(|| &self.current_root == anchor_root),
            TreeState::Pruned => false,
        }
    }

    pub fn to_retired_info(&self) -> Option<RetiredTreeInfo> {
        if self.state != TreeState::Retired {
            return None;
        }
        Some(RetiredTreeInfo {
            tree_id: self.tree_id,
            final_root: self.final_root.unwrap_or(self.current_root),
            leaf_count: self.leaf_count,
            retired_at_epoch: self.retired_at_epoch.unwrap_or(self.created_at_epoch),
            sunset_unix: self.sunset_unix.unwrap_or(0),
        })
    }
}

/// Persisted L1 deposit quote record in `FED_DEPOSITS_TABLE`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredDepositQuote {
    pub quote_id: String,
    pub tier: VaultTier,
    pub derivation_index: u32,
    pub address: String,
    pub addr_hash: Hash32,
    pub requested_amount_grains: u64,
    pub credited_grains: u64,
    pub confirmations: u64,
    pub required_confirmations: u64,
    pub state: MintQuoteState,
    pub created_unix: u64,
    pub expiry_unix: u64,
    /// Monitored for at least 30 days (`expiry_unix + 2_592_000`) for late deposits.
    pub monitor_until_unix: u64,
    pub l1_txid: Option<Hash32>,
    pub used_fast_confirmations: bool,
    pub fast_reorg_absorbed: bool,
    /// Cached canonical hash of the `/v1/mint/xsl` request that issued this quote (for idempotency).
    pub issued_request_hash: Option<Hash32>,
    /// Cached `MintResponse` returned on identical retries after `ISSUED`.
    pub issued_response: Option<MintResponse>,
    /// Owner's 83-byte SQIsign Round-3 Level 1 claim public key required to sign `POST /v1/mint/xsl`
    /// (`None` only for legacy pre-owner-binding quotes loaded from historical DBs).
    #[serde(default, with = "opt_hex83")]
    pub claim_pubkey: Option<[u8; PK_LEN]>,
    /// ML-DSA-65 quorum signatures attesting `(fed_id, quote_id, address, amount_grains, expiry_unix[, claim_pubkey])` (C7).
    #[serde(default)]
    pub guardian_sigs: Vec<GuardianSignature>,
    /// All L1 transaction IDs whose outputs were credited toward this deposit quote (H3 reorg safety).
    #[serde(default)]
    pub credited_l1_txids: Vec<Hash32>,
    /// Supplemental `PAID` quote IDs created for additional confirmed deposits to this address
    /// after this quote was already `ISSUED` (or could not absorb more under `max_mint_grains`).
    #[serde(default)]
    pub additional_quote_ids: Vec<String>,
}

impl StoredDepositQuote {
    pub fn to_public(&self) -> MintQuote {
        MintQuote {
            quote_id: self.quote_id.clone(),
            address: self.address.clone(),
            amount_grains: self.requested_amount_grains,
            credited_grains: self.credited_grains,
            confirmations: self.confirmations,
            required_confirmations: self.required_confirmations,
            state: self.state,
            expiry_unix: self.expiry_unix,
            monitor_until_unix: self.monitor_until_unix,
            l1_txid: self.l1_txid,
            claim_pubkey: self.claim_pubkey,
            guardian_sigs: self.guardian_sigs.clone(),
            additional_quote_ids: self.additional_quote_ids.clone(),
        }
    }
}

/// Persisted melt quote & confirmation-gated atomic state machine record in `MELTS_TABLE`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMeltRecord {
    pub quote_id: String,
    pub request_id: Option<String>,
    pub recipient_address: String,
    pub recipient_addr_version: u8,
    pub recipient_addr_hash: Hash32,
    pub payout_amount_grains: u64,
    pub fee_reserve_grains: u64,
    pub speed: MeltSpeed,
    pub state: MeltState,
    pub created_epoch_ts: u64,
    pub expiry_unix: u64,
    /// Set once the user submits a valid STARK burn (`UNPAID -> PENDING | AWAITING_REFILL`).
    pub in_tree_id: Option<u32>,
    pub out_tree_id: Option<u32>,
    pub nullifiers: Vec<Hash32>,
    /// Held change commitments — NEVER appended to `out_tree_id` until L1 reaches `standard_confirmations`!
    pub pending_out_commitments: Vec<Hash32>,
    pub pending_hints: Vec<RecoveryHintEnvelope>,
    pub fee_grains: u64,
    pub bind_digest: Hash32,
    /// Optional Path B BFT refund-note commitment bound inside `bind_digest`.
    pub refund_note_id: Option<Hash32>,
    pub refund_lock_hash: Option<Hash32>,
    /// Optional encrypted recovery hint for the Path B refund note (written to `RECOVERY_HINTS_TABLE`
    /// keyed to `(out_tree_id, refund_leaf_index)` on Path B refund).
    #[serde(default)]
    pub refund_recovery_hint: Option<RecoveryHintEnvelope>,
    /// Batch ID and L1 txid once broadcast.
    pub batch_id: Option<String>,
    pub l1_txid: Option<Hash32>,
    pub confirmations: u64,
    pub required_confirmations: u64,
    pub rbf_count: u32,
    /// Populated on `CONFIRMED` (or Path B `REFUNDED`).
    pub change_leaf_indices: Vec<u32>,
    /// Populated only on Path B `REFUNDED` when `refund_note_id` was committed.
    pub refund_leaf_index: Option<u32>,
    /// Historical-replay fallback: `(nullifier, preimage)` pairs from HTLC `Claim` inputs on a
    /// melt, promoted to `HTLC_PREIMAGES_TABLE` only if the melt transitions `PENDING -> SPENT`
    /// (`CONFIRMED` or Path B `REFUNDED`), and discarded on Path A un-spend.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claimed_htlc_preimages: Vec<(Hash32, Hash32)>,
    pub last_epoch_id: u64,
    pub last_epoch_timestamp: u64,
    pub guardian_sigs: Vec<GuardianSignature>,
}

/// Lifecycle state of an in-flight batched L1 melt transaction stored in `VAULT_UTXOS_TABLE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MeltBatchState {
    /// WAL durable intent persisted BEFORE calling `submit_tx`; reconciled via `get_tx` on restart.
    Broadcasting,
    Broadcast,
    Confirmed,
    /// Timeout reached; anti-zombie Hot Pool self-spend persisted (and broadcast) and must confirm
    /// `>= standard_confirmations` before melts transition to `REFUNDED`.
    Invalidating,
    Refunded,
}

/// Persisted in-flight L1 melt payout batch record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMeltBatch {
    pub batch_id: String,
    pub quote_ids: Vec<String>,
    pub state: MeltBatchState,
    pub l1_txid: Hash32,
    pub raw_tx_bytes: Vec<u8>,
    pub spent_inputs: Vec<PartialInput>,
    pub input_derivation_indices: Vec<u32>,
    pub input_descriptors: Vec<MultisigDescriptor>,
    pub change_descriptor: MultisigDescriptor,
    pub change_derivation_index: u32,
    pub change_amount_grains: u64,
    /// Index of the Hot Pool change output inside `raw_tx_bytes` (`None` once dropped as dust).
    #[serde(default)]
    pub change_out_index: Option<u32>,
    pub fee_grains: u64,
    pub rbf_count: u32,
    pub broadcast_epoch_ts: u64,
    pub last_retry_epoch_ts: u64,
    /// WAL pending FSS-RBF replacement persisted BEFORE calling `bump_tx`.
    #[serde(default)]
    pub pending_rbf_txid: Option<Hash32>,
    #[serde(default)]
    pub pending_rbf_raw_tx_bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub pending_rbf_fee_grains: Option<u64>,
    #[serde(default)]
    pub pending_rbf_change_amount_grains: Option<u64>,
    #[serde(default)]
    pub pending_rbf_change_out_index: Option<u32>,
    /// Anti-zombie self-spend txid & raw bytes persisted BEFORE calling `submit_tx`.
    pub invalidation_txid: Option<Hash32>,
    pub invalidation_raw_tx_bytes: Option<Vec<u8>>,
    /// Any additional Hot Pool UTXOs reserved specifically to fund the anti-zombie sweep fee.
    #[serde(default)]
    pub invalidation_reserved_outpoints: Vec<OutPoint>,
}

/// Kind of internal vault custody transfer reserving UTXOs in `VAULT_UTXOS_TABLE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VaultTransferKind {
    ColdToHotRefill,
    HotToColdSurplusSweep,
}

/// Lifecycle state of a persisted internal vault transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VaultTransferState {
    /// Exported for offline air-gapped Cold cosigning; Cold UTXOs are reserved until confirmed or expired.
    PendingExport,
    /// WAL durable intent persisted BEFORE `submit_tx` for automated Hot -> Cold surplus sweep.
    Broadcasting,
    Broadcast,
    Confirmed,
    Expired,
}

/// Persisted Cold -> Hot refill or Hot -> Cold surplus sweep tracking reserved UTXOs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredVaultTransfer {
    pub transfer_id: String,
    pub kind: VaultTransferKind,
    pub state: VaultTransferState,
    pub l1_txid: Option<Hash32>,
    pub raw_tx_bytes: Option<Vec<u8>>,
    pub reserved_outpoints: Vec<OutPoint>,
    pub amount_grains: u64,
    pub fee_grains: u64,
    pub created_epoch_ts: u64,
    pub expiry_epoch_ts: u64,
}

impl StoredMeltBatch {
    pub fn decode_tx(&self) -> FedResult<Transaction> {
        Transaction::from_bytes(&self.raw_tx_bytes)
    }
}

/// Cached swap idempotency entry in `SWAP_IDEMPOTENCY_TABLE`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSwapIdempotency {
    pub request_hash: Hash32,
    pub response: SwapResponse,
}

/// Cached melt idempotency entry in `MELT_IDEMPOTENCY_TABLE`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMeltIdempotency {
    pub request_hash: Hash32,
    pub quote_id: String,
}

/// Persisted recovery hint payload in `RECOVERY_HINTS_TABLE`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRecoveryHint {
    pub leaf_index: u32,
    pub ciphertext: Vec<u8>,
}

/// Cold archive summary returned when pruning a sunsetted `RETIRED` tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrunedTreeSnapshot {
    pub tree_id: u32,
    pub final_root: Hash32,
    pub leaf_count: u32,
    pub pruned_merkle_nodes: usize,
    pub pruned_spent_nullifiers: usize,
    pub pruned_recovery_hints: usize,
    pub spent_nullifiers_digest: Hash32,
    pub pruned_at_epoch: u64,
    pub guardian_sigs: Vec<GuardianSignature>,
}

trait StorageErr<T> {
    fn db_err(self) -> FedResult<T>;
}

impl<T, E: std::fmt::Display> StorageErr<T> for Result<T, E> {
    fn db_err(self) -> FedResult<T> {
        self.map_err(|e| FedError::Storage(e.to_string()))
    }
}

fn encode_json<T: Serialize>(val: &T, label: &str) -> FedResult<Vec<u8>> {
    serde_json::to_vec(val).map_err(|e| FedError::Storage(format!("encode {label}: {e}")))
}

fn decode_json<T: DeserializeOwned>(bytes: &[u8], label: &str) -> FedResult<T> {
    serde_json::from_slice(bytes).map_err(|e| FedError::Storage(format!("decode {label}: {e}")))
}

// Lightweight partial-deserialization probes for scan/prune/backfill paths so we skip decoding
// multi-KB ML-DSA-65 signature vectors and unrelated fields on every scanned row.
#[derive(Deserialize)]
struct DepositAddrHashProbe {
    addr_hash: Hash32,
}

#[derive(Deserialize)]
struct DepositExpiryProbe {
    quote_id: String,
    state: MintQuoteState,
    expiry_unix: u64,
}

#[derive(Deserialize)]
struct DepositObligationProbe {
    state: MintQuoteState,
    requested_amount_grains: u64,
    expiry_unix: u64,
}

#[derive(Deserialize)]
struct DepositPaidProbe {
    quote_id: String,
    state: MintQuoteState,
    credited_grains: u64,
}

#[derive(Deserialize)]
struct MeltExpiryProbe {
    quote_id: String,
    state: MeltState,
    expiry_unix: u64,
}

#[derive(Deserialize)]
struct MeltTreeProbe {
    state: MeltState,
    out_tree_id: Option<u32>,
}

#[derive(Deserialize)]
struct TreeStateProbe {
    state: TreeState,
}

#[derive(Deserialize)]
struct EpochPruneProbe {
    tree_id: u32,
    guardian_sigs: Vec<IgnoredAny>,
}

#[derive(Deserialize)]
struct ProposalTsProbe {
    epoch_timestamp: u64,
}

#[derive(Deserialize)]
struct BftLogTsProbe {
    proposal: ProposalTsProbe,
}

/// Distinguishes how a swap/melt idempotency lookup matched an existing committed record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdempotencyMatchKind {
    /// Matched directly by `request_id` (`req:<request_id>`).
    RequestId,
    /// Matched via the secondary `(in_tree_id, nullifiers[0])` key (`nf:<tree>:<nf0>`).
    Nullifier0,
}

/// ACID `redb`-backed federation storage handle.
pub struct FedStorage {
    db: Database,
    write_seq: AtomicU64,
}

impl std::fmt::Debug for FedStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FedStorage").finish()
    }
}

/// A read-only look at an existing on-disk database, for checking it from outside the engine.
///
/// Unlike [`FedStorage::open`] it never creates the file or its tables. While it is held, redb's
/// file lock keeps any daemon from opening the same database.
pub struct FedStorageProbe {
    db: Database,
}

impl FedStorageProbe {
    /// Open the existing database at `path`. Fails if it is missing or another process has it open.
    pub fn open(path: impl AsRef<Path>) -> FedResult<Self> {
        Ok(Self {
            db: Database::open(path).db_err()?,
        })
    }

    /// The state an engine wrote when it first started on this database, or `None` if none has.
    pub fn federation_state(&self) -> FedResult<Option<StoredFederationState>> {
        let rtx = self.db.begin_read().db_err()?;
        let tbl = match rtx.open_table(FED_META_TABLE) {
            Ok(tbl) => tbl,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(FedError::Storage(e.to_string())),
        };
        FedStorage::get_json_from_table(&tbl, META_KEY_STATE, "fed state")
    }
}

impl FedStorage {
    /// Open or create a persistent on-disk `redb` database at `path`.
    pub fn open(path: impl AsRef<Path>) -> FedResult<Self> {
        let db = Database::create(path).db_err()?;
        let store = Self {
            db,
            write_seq: AtomicU64::new(0),
        };
        store.ensure_tables()?;
        Ok(store)
    }

    /// Create an ACID in-memory `redb` database (exercises identical `redb` transaction logic).
    pub fn in_memory() -> FedResult<Self> {
        let db = Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .db_err()?;
        let store = Self {
            db,
            write_seq: AtomicU64::new(0),
        };
        store.ensure_tables()?;
        Ok(store)
    }

    fn backfill_expiry_index<T: DeserializeOwned>(
        wtx: &WriteTransaction,
        src_def: TableDefinition<'_, &'static str, &'static [u8]>,
        idx_def: TableDefinition<'_, (u64, &'static str), ()>,
        label: &str,
        extract: impl Fn(T) -> Option<(u64, String)>,
    ) -> FedResult<()> {
        let entries: Vec<(u64, String)> = {
            let tbl = wtx.open_table(src_def).db_err()?;
            let mut out = Vec::new();
            for item in tbl.iter().db_err()? {
                let (_, val) = item.db_err()?;
                if let Some(entry) = extract(decode_json(val.value(), label)?) {
                    out.push(entry);
                }
            }
            out
        };
        let mut idx = wtx.open_table(idx_def).db_err()?;
        for (exp, qid) in &entries {
            idx.insert((*exp, qid.as_str()), ()).db_err()?;
        }
        Ok(())
    }

    fn ensure_tables(&self) -> FedResult<()> {
        let wtx = self.db.begin_write().db_err()?;
        {
            wtx.open_table(EPOCHS_TABLE).db_err()?;
            wtx.open_table(FED_DEPOSITS_TABLE).db_err()?;
            wtx.open_table(UNPAID_DEPOSIT_EXPIRY_TABLE).db_err()?;
            wtx.open_table(PAID_UNISSUED_DEPOSITS_TABLE).db_err()?;
            wtx.open_table(MERKLE_TREES_TABLE).db_err()?;
            wtx.open_table(MERKLE_TREE_META_TABLE).db_err()?;
            wtx.open_table(SPENT_NULLIFIERS_TABLE).db_err()?;
            wtx.open_table(HTLC_PREIMAGES_TABLE).db_err()?;
            wtx.open_table(PENDING_NULLIFIERS_TABLE).db_err()?;
            wtx.open_table(MELTS_TABLE).db_err()?;
            wtx.open_table(UNPAID_MELT_EXPIRY_TABLE).db_err()?;
            wtx.open_table(SWAP_IDEMPOTENCY_TABLE).db_err()?;
            wtx.open_table(SWAP_IDEMPOTENCY_EXPIRY_TABLE).db_err()?;
            wtx.open_table(MELT_IDEMPOTENCY_TABLE).db_err()?;
            wtx.open_table(RECOVERY_HINTS_TABLE).db_err()?;
            wtx.open_table(VAULT_UTXOS_TABLE).db_err()?;
            wtx.open_table(FED_META_TABLE).db_err()?;
            wtx.open_table(BFT_LOG_TABLE).db_err()?;
            wtx.open_table(BFT_LOCK_TABLE).db_err()?;
            wtx.open_table(CREDITED_DEPOSIT_OUTPOINTS_TABLE).db_err()?;
            wtx.open_table(USED_GOV_CERTS_TABLE).db_err()?;

            // One-time backfill of unpaid quote expiry secondary indexes for existing databases.
            let needs_expiry_backfill = wtx
                .open_table(FED_META_TABLE)
                .db_err()?
                .get(META_KEY_UNPAID_EXPIRY_IDX_V1)
                .db_err()?
                .is_none();
            if needs_expiry_backfill {
                Self::backfill_expiry_index(
                    &wtx,
                    FED_DEPOSITS_TABLE,
                    UNPAID_DEPOSIT_EXPIRY_TABLE,
                    "deposit quote",
                    |q: DepositExpiryProbe| {
                        matches!(
                            q.state,
                            MintQuoteState::Unpaid | MintQuoteState::SeenMempool
                        )
                        .then_some((q.expiry_unix, q.quote_id))
                    },
                )?;
                Self::backfill_expiry_index(
                    &wtx,
                    MELTS_TABLE,
                    UNPAID_MELT_EXPIRY_TABLE,
                    "melt record",
                    |m: MeltExpiryProbe| {
                        (m.state == MeltState::Unpaid).then_some((m.expiry_unix, m.quote_id))
                    },
                )?;
                wtx.open_table(FED_META_TABLE)
                    .db_err()?
                    .insert(META_KEY_UNPAID_EXPIRY_IDX_V1, b"1".as_slice())
                    .db_err()?;
            }

            // One-time backfill of the paid-unissued deposit index for existing databases.
            let needs_paid_backfill = wtx
                .open_table(FED_META_TABLE)
                .db_err()?
                .get(META_KEY_PAID_UNISSUED_IDX_V1)
                .db_err()?
                .is_none();
            if needs_paid_backfill {
                let paid: Vec<(String, u64)> = {
                    let tbl = wtx.open_table(FED_DEPOSITS_TABLE).db_err()?;
                    let mut out = Vec::new();
                    for item in tbl.iter().db_err()? {
                        let (_, val) = item.db_err()?;
                        let q: DepositPaidProbe = decode_json(val.value(), "deposit quote")?;
                        if q.state == MintQuoteState::Paid {
                            out.push((q.quote_id, q.credited_grains));
                        }
                    }
                    out
                };
                let mut idx = wtx.open_table(PAID_UNISSUED_DEPOSITS_TABLE).db_err()?;
                for (qid, credited) in &paid {
                    idx.insert(qid.as_str(), *credited).db_err()?;
                }
                drop(idx);
                wtx.open_table(FED_META_TABLE)
                    .db_err()?
                    .insert(META_KEY_PAID_UNISSUED_IDX_V1, b"1".as_slice())
                    .db_err()?;
            }
        }
        wtx.commit().db_err()?;
        Ok(())
    }

    /// Monotonic counter incremented on every write transaction, allowing HTTP read caches
    /// to invalidate immediately when local or BFT state mutates without acquiring DB locks.
    pub fn write_revision(&self) -> u64 {
        self.write_seq.load(Ordering::Acquire)
    }

    pub fn begin_write(&self) -> FedResult<WriteTransaction> {
        let wtx = self.db.begin_write().db_err()?;
        self.write_seq.fetch_add(1, Ordering::AcqRel);
        Ok(wtx)
    }

    /// Compact the underlying `redb` database file in place to return freed pages to the OS.
    pub fn compact(&mut self) -> FedResult<bool> {
        self.db.compact().db_err()
    }

    // --- Generic `redb` JSON/table helpers ---

    fn table_len<K: Key + 'static, V: Value + 'static>(
        &self,
        def: TableDefinition<'_, K, V>,
    ) -> FedResult<usize> {
        let rtx = self.db.begin_read().db_err()?;
        let tbl = rtx.open_table(def).db_err()?;
        Ok(tbl.len().db_err()? as usize)
    }

    fn get_json_from_table<K, T, Tbl>(
        tbl: &Tbl,
        key: K::SelfType<'_>,
        label: &str,
    ) -> FedResult<Option<T>>
    where
        K: Key + 'static,
        Tbl: ReadableTable<K, &'static [u8]>,
        T: DeserializeOwned,
    {
        let Some(guard) = tbl.get(key).db_err()? else {
            return Ok(None);
        };
        decode_json(guard.value(), label).map(Some)
    }

    fn get_json<K, T>(
        &self,
        def: TableDefinition<'_, K, &'static [u8]>,
        key: K::SelfType<'_>,
        label: &str,
    ) -> FedResult<Option<T>>
    where
        K: Key + 'static,
        T: DeserializeOwned,
    {
        let rtx = self.db.begin_read().db_err()?;
        let tbl = rtx.open_table(def).db_err()?;
        Self::get_json_from_table(&tbl, key, label)
    }

    fn get_json_in_wtx<K, T>(
        wtx: &WriteTransaction,
        def: TableDefinition<'_, K, &'static [u8]>,
        key: K::SelfType<'_>,
        label: &str,
    ) -> FedResult<Option<T>>
    where
        K: Key + 'static,
        T: DeserializeOwned,
    {
        let tbl = wtx.open_table(def).db_err()?;
        Self::get_json_from_table(&tbl, key, label)
    }

    fn put_json_in_wtx<K, T>(
        wtx: &WriteTransaction,
        def: TableDefinition<'_, K, &'static [u8]>,
        key: K::SelfType<'_>,
        val: &T,
        label: &str,
    ) -> FedResult<()>
    where
        K: Key + 'static,
        T: Serialize,
    {
        let bytes = encode_json(val, label)?;
        let mut tbl = wtx.open_table(def).db_err()?;
        tbl.insert(key, bytes.as_slice()).db_err()?;
        Ok(())
    }

    fn list_json<K, T>(
        &self,
        def: TableDefinition<'_, K, &'static [u8]>,
        label: &str,
    ) -> FedResult<Vec<T>>
    where
        K: Key + 'static,
        T: DeserializeOwned,
    {
        let rtx = self.db.begin_read().db_err()?;
        let tbl = rtx.open_table(def).db_err()?;
        let mut out = Vec::new();
        for item in tbl.iter().db_err()? {
            let (_, val) = item.db_err()?;
            out.push(decode_json(val.value(), label)?);
        }
        Ok(out)
    }

    fn list_json_str_range<T: DeserializeOwned>(
        &self,
        def: TableDefinition<'_, &'static str, &'static [u8]>,
        range: Range<&str>,
        label: &str,
    ) -> FedResult<Vec<T>> {
        let rtx = self.db.begin_read().db_err()?;
        let tbl = rtx.open_table(def).db_err()?;
        let mut out = Vec::new();
        for item in tbl.range(range).db_err()? {
            let (_, val) = item.db_err()?;
            out.push(decode_json(val.value(), label)?);
        }
        Ok(out)
    }

    fn count_expiry_index_from(
        &self,
        def: TableDefinition<'_, (u64, &'static str), ()>,
        now_unix: u64,
    ) -> FedResult<usize> {
        let rtx = self.db.begin_read().db_err()?;
        let idx = rtx.open_table(def).db_err()?;
        let mut count = 0usize;
        for item in idx.range((now_unix, "")..).db_err()? {
            let _ = item.db_err()?;
            count += 1;
        }
        Ok(count)
    }

    fn expire_unpaid_quotes_in_wtx<T>(
        wtx: &WriteTransaction,
        idx_def: TableDefinition<'_, (u64, &'static str), ()>,
        now_unix: u64,
        load: impl Fn(&WriteTransaction, &str) -> FedResult<Option<T>>,
        should_expire: impl Fn(&T) -> bool,
        mark_expired: impl Fn(&mut T),
        write: impl Fn(&WriteTransaction, &T) -> FedResult<()>,
    ) -> FedResult<usize> {
        if now_unix == 0 {
            return Ok(0);
        }
        let expired_keys: Vec<(u64, String)> = {
            let idx = wtx.open_table(idx_def).db_err()?;
            let mut out = Vec::new();
            for item in idx.range(..(now_unix, "")).db_err()? {
                let (k, _) = item.db_err()?;
                let (exp, qid) = k.value();
                out.push((exp, qid.to_string()));
            }
            out
        };
        let mut count = 0usize;
        for (exp, qid) in expired_keys {
            if let Some(mut rec) = load(wtx, &qid)? {
                if should_expire(&rec) {
                    mark_expired(&mut rec);
                    write(wtx, &rec)?;
                    count += 1;
                    continue;
                }
            }
            // Remove any stale index entry whose primary record is already non-unpaid or absent.
            wtx.open_table(idx_def)
                .db_err()?
                .remove((exp, qid.as_str()))
                .db_err()?;
        }
        Ok(count)
    }

    /// Count currently stored rows in `EPOCHS_TABLE`.
    pub fn epoch_count(&self) -> FedResult<usize> {
        self.table_len(EPOCHS_TABLE)
    }

    /// Count currently stored rows in `BFT_LOG_TABLE`.
    pub fn bft_log_count(&self) -> FedResult<usize> {
        self.table_len(BFT_LOG_TABLE)
    }

    /// Count currently stored rows in `SWAP_IDEMPOTENCY_TABLE`.
    pub fn swap_idempotency_count(&self) -> FedResult<usize> {
        self.table_len(SWAP_IDEMPOTENCY_TABLE)
    }

    // --- Federation metadata ---

    pub fn load_fed_state(&self) -> FedResult<Option<StoredFederationState>> {
        self.get_json(FED_META_TABLE, META_KEY_STATE, "fed state")
    }

    pub fn write_fed_state(wtx: &WriteTransaction, state: &StoredFederationState) -> FedResult<()> {
        Self::put_json_in_wtx(wtx, FED_META_TABLE, META_KEY_STATE, state, "fed state")
    }

    // --- Epochs ---

    pub fn write_epoch(wtx: &WriteTransaction, epoch: &StoredEpochHeader) -> FedResult<()> {
        Self::put_json_in_wtx(wtx, EPOCHS_TABLE, epoch.epoch_id, epoch, "epoch")
    }

    pub fn load_epoch(&self, epoch_id: u64) -> FedResult<Option<StoredEpochHeader>> {
        self.get_json(EPOCHS_TABLE, epoch_id, "epoch")
    }

    /// Find the highest-epoch `StoredEpochHeader` matching `(tree_id, anchor_root)` with at least
    /// `min_sigs` ML-DSA-65 quorum signatures (used in v0.2 single-key distributed mode so read
    /// endpoints return full `$M$-of-$N$` quorum attestations from finalized BFT epochs).
    pub fn load_latest_quorum_epoch_for_tree(
        &self,
        tree_id: u32,
        anchor_root: &Hash32,
        min_sigs: usize,
    ) -> FedResult<Option<StoredEpochHeader>> {
        let rtx = self.db.begin_read().db_err()?;
        let tbl = rtx.open_table(EPOCHS_TABLE).db_err()?;
        // Reverse-iterate from the highest epoch_id so the first match is immediately optimal.
        for item in tbl.iter().db_err()?.rev() {
            let (_, val) = item.db_err()?;
            let hdr: StoredEpochHeader = decode_json(val.value(), "epoch")?;
            if hdr.tree_id == tree_id
                && &hdr.anchor_root == anchor_root
                && hdr.guardian_sigs.len() >= min_sigs
            {
                return Ok(Some(hdr));
            }
        }
        Ok(None)
    }

    /// Prune up to `max_delete` superseded `EPOCHS_TABLE` rows inside `wtx`, keeping:
    /// - all epochs within `latest_epoch_id.saturating_sub(keep_tail)..=latest_epoch_id`, AND
    /// - the highest-epoch finalized quorum header (`guardian_sigs.len() >= min_quorum_sigs`,
    ///   falling back to the highest header if none reached `min_quorum_sigs`) for every
    ///   non-pruned (`Active | Retired`) Merkle tree.
    ///
    /// Bounds the reverse scan to at most `keep_tail + live_trees + 2 * max_delete` rows so the
    /// first commit on a large pre-existing database never stalls consensus under the commit lock.
    /// Because the scan is descending and only visited rows can be removed, unvisited older rows
    /// (including an older retired tree's best quorum header) are never deleted prematurely.
    pub fn prune_superseded_epochs_in_wtx(
        wtx: &WriteTransaction,
        latest_epoch_id: u64,
        min_quorum_sigs: usize,
        keep_tail: u64,
        max_delete: usize,
    ) -> FedResult<usize> {
        if max_delete == 0 {
            return Ok(0);
        }
        let min_tail_epoch = latest_epoch_id.saturating_sub(keep_tail);

        // Identify all non-pruned trees whose latest quorum epoch header must remain queryable.
        let mut live_trees = BTreeSet::new();
        {
            let tree_tbl = wtx.open_table(MERKLE_TREE_META_TABLE).db_err()?;
            for item in tree_tbl.iter().db_err()? {
                let (k, val) = item.db_err()?;
                let probe: TreeStateProbe = decode_json(val.value(), "tree meta")?;
                if probe.state != TreeState::Pruned {
                    live_trees.insert(k.value());
                }
            }
        }

        let mut keep_ids: BTreeSet<u64> = BTreeSet::new();
        let mut best_quorum_for_tree: BTreeMap<u32, u64> = BTreeMap::new();
        let mut best_any_for_tree: BTreeMap<u32, u64> = BTreeMap::new();
        let mut candidate_old_ids: Vec<u64> = Vec::new();
        let candidate_cap = max_delete.saturating_add(live_trees.len());
        let max_scan = usize::try_from(keep_tail)
            .unwrap_or(usize::MAX)
            .saturating_add(live_trees.len())
            .saturating_add(max_delete.saturating_mul(2))
            .max(max_delete);

        {
            let tbl = wtx.open_table(EPOCHS_TABLE).db_err()?;
            let total_rows = tbl.len().db_err()?;
            if total_rows <= keep_tail.saturating_add(live_trees.len().max(1) as u64) {
                return Ok(0);
            }
            let mut scanned = 0usize;
            for item in tbl.iter().db_err()?.rev() {
                let (k, val) = item.db_err()?;
                scanned = scanned.saturating_add(1);
                let eid = k.value();
                let hdr: EpochPruneProbe = decode_json(val.value(), "epoch")?;
                if live_trees.contains(&hdr.tree_id) {
                    best_any_for_tree.entry(hdr.tree_id).or_insert(eid);
                    if hdr.guardian_sigs.len() >= min_quorum_sigs {
                        best_quorum_for_tree.entry(hdr.tree_id).or_insert(eid);
                    }
                }
                if eid >= min_tail_epoch {
                    keep_ids.insert(eid);
                } else {
                    candidate_old_ids.push(eid);
                }
                if candidate_old_ids.len() >= candidate_cap || scanned >= max_scan {
                    break;
                }
            }
        }

        for tree_id in &live_trees {
            if let Some(&eid) = best_quorum_for_tree
                .get(tree_id)
                .or_else(|| best_any_for_tree.get(tree_id))
            {
                keep_ids.insert(eid);
            }
        }

        let to_remove: Vec<u64> = candidate_old_ids
            .into_iter()
            .filter(|eid| !keep_ids.contains(eid))
            .take(max_delete)
            .collect();
        if to_remove.is_empty() {
            return Ok(0);
        }

        let mut tbl = wtx.open_table(EPOCHS_TABLE).db_err()?;
        for eid in &to_remove {
            tbl.remove(*eid).db_err()?;
        }
        Ok(to_remove.len())
    }

    // --- Distributed BFT Log (`BFT_LOG_TABLE`) & Safety Lock (`BFT_LOCK_TABLE`) ---

    pub fn load_bft_replica_state(&self) -> FedResult<Option<BftReplicaState>> {
        self.get_json(BFT_LOCK_TABLE, BFT_LOCK_KEY, "bft replica state")
    }

    pub fn load_bft_replica_state_in_wtx(
        wtx: &WriteTransaction,
    ) -> FedResult<Option<BftReplicaState>> {
        Self::get_json_in_wtx(wtx, BFT_LOCK_TABLE, BFT_LOCK_KEY, "bft replica state")
    }

    pub fn write_bft_replica_state_in_wtx(
        wtx: &WriteTransaction,
        state: &BftReplicaState,
    ) -> FedResult<()> {
        Self::put_json_in_wtx(
            wtx,
            BFT_LOCK_TABLE,
            BFT_LOCK_KEY,
            state,
            "bft replica state",
        )
    }

    pub fn load_bft_log_entry(&self, epoch_seq: u64) -> FedResult<Option<BftLogEntry>> {
        self.get_json(BFT_LOG_TABLE, epoch_seq, "bft log entry")
    }

    pub fn load_bft_log_entry_in_wtx(
        wtx: &WriteTransaction,
        epoch_seq: u64,
    ) -> FedResult<Option<BftLogEntry>> {
        Self::get_json_in_wtx(wtx, BFT_LOG_TABLE, epoch_seq, "bft log entry")
    }

    pub fn write_bft_log_entry_in_wtx(
        wtx: &WriteTransaction,
        entry: &BftLogEntry,
    ) -> FedResult<()> {
        Self::put_json_in_wtx(wtx, BFT_LOG_TABLE, entry.epoch_seq, entry, "bft log entry")
    }

    /// Return the lowest `epoch_seq` currently retained in `BFT_LOG_TABLE` (`None` if empty).
    pub fn earliest_bft_log_seq(&self) -> FedResult<Option<u64>> {
        let rtx = self.db.begin_read().db_err()?;
        let tbl = rtx.open_table(BFT_LOG_TABLE).db_err()?;
        if let Some(item) = tbl.iter().db_err()?.next() {
            let (k, _) = item.db_err()?;
            return Ok(Some(k.value()));
        }
        Ok(None)
    }

    pub fn list_bft_log_from(&self, from_seq: u64, limit: usize) -> FedResult<Vec<BftLogEntry>> {
        self.list_bft_log_from_budget(from_seq, limit, usize::MAX)
    }

    /// Return up to `max_entries` committed `BftLogEntry` records starting at `from_seq` while
    /// keeping total serialized JSON byte size within `max_bytes` (always returns at least 1 entry
    /// when `max_entries > 0` and `from_seq` exists so a single large entry never stalls sync).
    ///
    /// Returns an empty vector if `from_seq` has already been pruned on this replica (so peers can
    /// fall back to an archive guardian with `--bft-log-retention-secs 0` or detect that they must
    /// restore from a recent backup within the retention window).
    pub fn list_bft_log_from_budget(
        &self,
        from_seq: u64,
        max_entries: usize,
        max_bytes: usize,
    ) -> FedResult<Vec<BftLogEntry>> {
        if max_entries == 0 || max_bytes == 0 {
            return Ok(Vec::new());
        }
        let rtx = self.db.begin_read().db_err()?;
        let tbl = rtx.open_table(BFT_LOG_TABLE).db_err()?;
        let mut out = Vec::new();
        let mut total_bytes = 2usize; // JSON array brackets `[]`
        for item in tbl.range(from_seq..=u64::MAX).db_err()? {
            if out.len() >= max_entries {
                break;
            }
            let (key, val) = item.db_err()?;
            if out.is_empty() && from_seq >= 1 && key.value() != from_seq {
                // `from_seq` was pruned on this replica (first available entry is higher).
                // Return an empty page so lagging peers cleanly fall back to another peer.
                return Ok(Vec::new());
            }
            let entry_len = val.value().len().saturating_add(1); // comma separator
            if !out.is_empty() && total_bytes.saturating_add(entry_len) > max_bytes {
                break;
            }
            let entry: BftLogEntry = decode_json(val.value(), "bft log entry")?;
            total_bytes = total_bytes.saturating_add(entry_len);
            out.push(entry);
        }
        Ok(out)
    }

    /// Prune committed `BFT_LOG_TABLE` entries whose `proposal.epoch_timestamp <= cutoff_ts`,
    /// always preserving at least the most recent `min_keep_epochs` committed epochs.
    ///
    /// Runs in `O(expired)` time because `BFT_LOG_TABLE` is ordered by monotonic `epoch_seq`
    /// and the BFT consensus clock (`proposal.epoch_timestamp`) is monotonically non-decreasing.
    pub fn prune_bft_log_older_than(
        &self,
        current_epoch_seq: u64,
        cutoff_ts: u64,
        min_keep_epochs: u64,
        max_delete: usize,
    ) -> FedResult<usize> {
        if max_delete == 0 {
            return Ok(0);
        }
        let max_prune_seq = current_epoch_seq.saturating_sub(min_keep_epochs);
        if max_prune_seq == 0 {
            return Ok(0);
        }

        let mut to_delete: Vec<u64> = Vec::new();
        {
            let rtx = self.db.begin_read().db_err()?;
            let tbl = rtx.open_table(BFT_LOG_TABLE).db_err()?;
            for item in tbl.range(1u64..=max_prune_seq).db_err()? {
                if to_delete.len() >= max_delete {
                    break;
                }
                let (k, val) = item.db_err()?;
                let probe: BftLogTsProbe = decode_json(val.value(), "bft log entry")?;
                if probe.proposal.epoch_timestamp > cutoff_ts {
                    break;
                }
                to_delete.push(k.value());
            }
        }

        if to_delete.is_empty() {
            return Ok(0);
        }

        let wtx = self.begin_write()?;
        {
            let mut tbl = wtx.open_table(BFT_LOG_TABLE).db_err()?;
            for seq in &to_delete {
                tbl.remove(*seq).db_err()?;
            }
        }
        wtx.commit().db_err()?;
        Ok(to_delete.len())
    }

    // --- Merkle trees (sparse ACID depth-28 trees) ---

    pub fn load_tree_meta(&self, tree_id: u32) -> FedResult<Option<StoredTreeMeta>> {
        self.get_json(MERKLE_TREE_META_TABLE, tree_id, "tree meta")
    }

    pub fn load_tree_meta_in_wtx(
        wtx: &WriteTransaction,
        tree_id: u32,
    ) -> FedResult<Option<StoredTreeMeta>> {
        Self::get_json_in_wtx(wtx, MERKLE_TREE_META_TABLE, tree_id, "tree meta")
    }

    pub fn write_tree_meta(wtx: &WriteTransaction, meta: &StoredTreeMeta) -> FedResult<()> {
        Self::put_json_in_wtx(wtx, MERKLE_TREE_META_TABLE, meta.tree_id, meta, "tree meta")
    }

    pub fn list_all_tree_metas(&self) -> FedResult<Vec<StoredTreeMeta>> {
        let mut out: Vec<StoredTreeMeta> = self.list_json(MERKLE_TREE_META_TABLE, "tree meta")?;
        out.sort_by_key(|m| m.tree_id);
        Ok(out)
    }

    /// Append a batch of commitments to `tree_id` inside an active `WriteTransaction`, updating
    /// `MERKLE_TREES_TABLE` and `MERKLE_TREE_META_TABLE` atomically.
    pub fn append_commitments_in_wtx(
        wtx: &WriteTransaction,
        tree_id: u32,
        commitments: &[Hash32],
    ) -> FedResult<(Vec<u32>, StoredTreeMeta)> {
        let mut meta = Self::load_tree_meta_in_wtx(wtx, tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("merkle tree {tree_id}")))?;
        if meta.state != TreeState::Active {
            return Err(FedError::InvalidRequest(format!(
                "merkle tree {tree_id} is {:?}, cannot append",
                meta.state
            )));
        }
        let needed = u64::from(meta.leaf_count) + commitments.len() as u64;
        if needed > u64::from(MAX_TREE_LEAVES) {
            return Err(FedError::Conflict(format!(
                "merkle tree {tree_id} full ({MAX_TREE_LEAVES} leaves); rotation required"
            )));
        }

        let mut leaf_indices = Vec::with_capacity(commitments.len());
        let empties = empty_roots();
        {
            let mut nodes = wtx.open_table(MERKLE_TREES_TABLE).db_err()?;
            for cm in commitments {
                let leaf_index = meta.leaf_count;
                let mut current = merkle_leaf_hash(cm);
                let mut idx = leaf_index;
                nodes.insert((tree_id, 0u8, idx), current).db_err()?;

                for level in 0..(TREE_DEPTH as u8) {
                    let sibling = match nodes.get((tree_id, level, idx ^ 1)).db_err()? {
                        Some(v) => v.value(),
                        None => empties[level as usize],
                    };
                    let parent = if (idx & 1) == 0 {
                        merkle_node_hash(&current, &sibling)
                    } else {
                        merkle_node_hash(&sibling, &current)
                    };
                    idx >>= 1;
                    nodes.insert((tree_id, level + 1, idx), parent).db_err()?;
                    current = parent;
                }
                meta.leaf_count += 1;
                meta.current_root = current;
                leaf_indices.push(leaf_index);
            }
        }
        meta.push_root(meta.current_root);
        Self::write_tree_meta(wtx, &meta)?;
        Ok((leaf_indices, meta))
    }

    /// Compute the depth-28 authentication path for `(tree_id, leaf_index)` from `MERKLE_TREES_TABLE`
    /// within a single MVCC read snapshot.
    pub fn read_merkle_path(
        &self,
        tree_id: u32,
        leaf_index: u32,
    ) -> FedResult<(Vec<Hash32>, StoredTreeMeta)> {
        let rtx = self.db.begin_read().db_err()?;
        let meta_tbl = rtx.open_table(MERKLE_TREE_META_TABLE).db_err()?;
        let meta: StoredTreeMeta = Self::get_json_from_table(&meta_tbl, tree_id, "tree meta")?
            .ok_or_else(|| FedError::NotFound(format!("merkle tree {tree_id}")))?;
        if meta.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(tree_id));
        }
        if leaf_index >= meta.leaf_count {
            return Err(FedError::NotFound(format!(
                "leaf_index {leaf_index} >= leaf_count {} in tree {tree_id}",
                meta.leaf_count
            )));
        }
        let nodes = rtx.open_table(MERKLE_TREES_TABLE).db_err()?;
        let empties = empty_roots();
        let mut siblings = Vec::with_capacity(TREE_DEPTH);
        let mut idx = leaf_index;
        for level in 0..(TREE_DEPTH as u8) {
            let sib = match nodes.get((tree_id, level, idx ^ 1)).db_err()? {
                Some(v) => v.value(),
                None => empties[level as usize],
            };
            siblings.push(sib);
            idx >>= 1;
        }
        Ok((siblings, meta))
    }

    /// Export a `2^bucket_height` leaf chunk (default `bucket_height = 10` -> 1,024 leaves) plus
    /// the `TREE_DEPTH - bucket_height` upper siblings for privacy-preserving subtree sync,
    /// reading tree metadata and nodes from a single MVCC snapshot.
    pub fn read_merkle_subtree(
        &self,
        tree_id: u32,
        bucket_index: u32,
        bucket_height: u8,
    ) -> FedResult<(Vec<Hash32>, Vec<Hash32>, StoredTreeMeta)> {
        if (bucket_height as usize) > TREE_DEPTH {
            return Err(FedError::InvalidRequest(format!(
                "bucket_height {bucket_height} > TREE_DEPTH {TREE_DEPTH}"
            )));
        }
        let bucket_size = 1u32 << bucket_height;
        let start = bucket_index
            .checked_mul(bucket_size)
            .ok_or_else(|| FedError::InvalidRequest("bucket_index overflow".into()))?;
        if start >= MAX_TREE_LEAVES {
            return Err(FedError::InvalidRequest("bucket_index out of range".into()));
        }

        let rtx = self.db.begin_read().db_err()?;
        let meta_tbl = rtx.open_table(MERKLE_TREE_META_TABLE).db_err()?;
        let meta: StoredTreeMeta = Self::get_json_from_table(&meta_tbl, tree_id, "tree meta")?
            .ok_or_else(|| FedError::NotFound(format!("merkle tree {tree_id}")))?;
        if meta.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(tree_id));
        }

        let nodes = rtx.open_table(MERKLE_TREES_TABLE).db_err()?;
        let empties = empty_roots();

        let mut leaves = vec![empties[0]; bucket_size as usize];
        let end = start.saturating_add(bucket_size);
        for item in nodes
            .range((tree_id, 0u8, start)..(tree_id, 0u8, end))
            .db_err()?
        {
            let (k, v) = item.db_err()?;
            let (_, _, leaf_idx) = k.value();
            leaves[(leaf_idx - start) as usize] = v.value();
        }

        let mut upper_siblings = Vec::with_capacity(TREE_DEPTH - bucket_height as usize);
        let mut idx = bucket_index;
        for level in bucket_height..(TREE_DEPTH as u8) {
            let sib = match nodes.get((tree_id, level, idx ^ 1)).db_err()? {
                Some(v) => v.value(),
                None => empties[level as usize],
            };
            upper_siblings.push(sib);
            idx >>= 1;
        }

        Ok((leaves, upper_siblings, meta))
    }

    /// Prune all Merkle nodes, spent nullifiers, and recovery hints belonging to `tree_id` inside
    /// `wtx`, transitioning `tree_id` to `TreeState::Pruned`.
    pub fn prune_tree_partitions_in_wtx(
        wtx: &WriteTransaction,
        tree_id: u32,
    ) -> FedResult<(usize, usize, usize, Hash32)> {
        // 1. Prune MERKLE_TREES_TABLE entries for tree_id.
        let pruned_nodes = {
            let mut tbl = wtx.open_table(MERKLE_TREES_TABLE).db_err()?;
            let keys: Vec<(u32, u8, u32)> = tbl
                .range((tree_id, 0u8, 0u32)..=(tree_id, u8::MAX, u32::MAX))
                .db_err()?
                .map(|res| res.map(|(k, _)| k.value()))
                .collect::<Result<_, _>>()
                .db_err()?;
            let count = keys.len();
            for k in keys {
                tbl.remove(k).db_err()?;
            }
            count
        };

        // 2. Hash & prune SPENT_NULLIFIERS_TABLE partition for tree_id.
        let (pruned_nfs, nf_digest) = {
            let mut tbl = wtx.open_table(SPENT_NULLIFIERS_TABLE).db_err()?;
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"scruple-ecash-prune-nf-v1");
            hasher.update(&tree_id.to_le_bytes());
            let mut keys: Vec<Vec<u8>> = Vec::new();
            for item in tbl
                .range((tree_id, &[][..])..=(tree_id, &[0xffu8; 32][..]))
                .db_err()?
            {
                let (k, _) = item.db_err()?;
                let (_, nf) = k.value();
                hasher.update(nf);
                keys.push(nf.to_vec());
            }
            let count = keys.len();
            for nf in &keys {
                tbl.remove((tree_id, nf.as_slice())).db_err()?;
            }
            (count, *hasher.finalize().as_bytes())
        };

        // 3. Prune RECOVERY_HINTS_TABLE partition for tree_id.
        let pruned_hints = {
            let mut tbl = wtx.open_table(RECOVERY_HINTS_TABLE).db_err()?;
            let mut keys: Vec<Vec<u8>> = Vec::new();
            for item in tbl
                .range((tree_id, &[][..])..=(tree_id, &[0xffu8; 16][..]))
                .db_err()?
            {
                let (k, _) = item.db_err()?;
                let (_, tag) = k.value();
                keys.push(tag.to_vec());
            }
            let count = keys.len();
            for tag in &keys {
                tbl.remove((tree_id, tag.as_slice())).db_err()?;
            }
            count
        };

        // 4. Prune HTLC_PREIMAGES_TABLE partition for tree_id alongside SPENT_NULLIFIERS_TABLE.
        {
            let mut tbl = wtx.open_table(HTLC_PREIMAGES_TABLE).db_err()?;
            let mut keys: Vec<Vec<u8>> = Vec::new();
            for item in tbl
                .range((tree_id, &[][..])..=(tree_id, &[0xffu8; 32][..]))
                .db_err()?
            {
                let (k, _) = item.db_err()?;
                let (_, nf) = k.value();
                keys.push(nf.to_vec());
            }
            for nf in &keys {
                tbl.remove((tree_id, nf.as_slice())).db_err()?;
            }
        }

        Ok((pruned_nodes, pruned_nfs, pruned_hints, nf_digest))
    }

    // --- Nullifiers (partitioned by `tree_id`) ---

    pub fn check_nullifier_states(
        &self,
        tree_id: u32,
        nullifiers: &[Hash32],
    ) -> FedResult<Vec<NullifierState>> {
        self.check_nullifier_states_with_preimages(tree_id, nullifiers)
            .map(|(states, _)| states)
    }

    /// Check nullifier states together with any recorded HTLC claim preimages inside a single
    /// consistent `redb` read snapshot (SIP-0002 §6.5).
    ///
    /// Returns an empty `preimages` vector whenever no queried nullifier has a recorded preimage,
    /// avoiding extra allocation and keeping standard bearer responses zero-overhead on the wire.
    pub fn check_nullifier_states_with_preimages(
        &self,
        tree_id: u32,
        nullifiers: &[Hash32],
    ) -> FedResult<(Vec<NullifierState>, Vec<Option<Hash32>>)> {
        let rtx = self.db.begin_read().db_err()?;
        let meta_tbl = rtx.open_table(MERKLE_TREE_META_TABLE).db_err()?;
        let probe: TreeStateProbe = Self::get_json_from_table(&meta_tbl, tree_id, "tree meta")?
            .ok_or_else(|| FedError::NotFound(format!("merkle tree {tree_id}")))?;
        if probe.state == TreeState::Pruned {
            return Ok((vec![NullifierState::Pruned; nullifiers.len()], Vec::new()));
        }
        let spent = rtx.open_table(SPENT_NULLIFIERS_TABLE).db_err()?;
        let pending = rtx.open_table(PENDING_NULLIFIERS_TABLE).db_err()?;
        let htlc_preimages = rtx.open_table(HTLC_PREIMAGES_TABLE).db_err()?;
        let mut states = Vec::with_capacity(nullifiers.len());
        let mut preimages: Vec<Option<Hash32>> = Vec::new();
        for (idx, nf) in nullifiers.iter().enumerate() {
            if spent.get((tree_id, nf.as_slice())).db_err()?.is_some() {
                states.push(NullifierState::Spent);
                if let Some(guard) = htlc_preimages.get((tree_id, nf.as_slice())).db_err()? {
                    if preimages.is_empty() {
                        preimages.resize(nullifiers.len(), None);
                    }
                    preimages[idx] = Some(guard.value());
                }
            } else if pending.get((tree_id, nf.as_slice())).db_err()?.is_some() {
                states.push(NullifierState::Pending);
            } else {
                states.push(NullifierState::Unspent);
            }
        }
        Ok((states, preimages))
    }

    pub fn ensure_nullifiers_unspent_in_wtx(
        wtx: &WriteTransaction,
        tree_id: u32,
        nullifiers: &[Hash32],
    ) -> FedResult<()> {
        // C6 defense-in-depth: never treat nullifiers as unspent on a PRUNED sunset tree whose
        // SPENT_NULLIFIERS_TABLE partition was already wiped!
        let probe: TreeStateProbe =
            Self::get_json_in_wtx(wtx, MERKLE_TREE_META_TABLE, tree_id, "tree meta")?
                .ok_or_else(|| FedError::NotFound(format!("merkle tree {tree_id}")))?;
        if probe.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(tree_id));
        }
        let spent = wtx.open_table(SPENT_NULLIFIERS_TABLE).db_err()?;
        let pending = wtx.open_table(PENDING_NULLIFIERS_TABLE).db_err()?;
        for nf in nullifiers {
            if spent.get((tree_id, nf.as_slice())).db_err()?.is_some() {
                return Err(FedError::NullifierAlreadySpent);
            }
            if pending.get((tree_id, nf.as_slice())).db_err()?.is_some() {
                return Err(FedError::NullifierPending);
            }
        }
        Ok(())
    }

    pub fn mark_nullifiers_spent_in_wtx(
        wtx: &WriteTransaction,
        tree_id: u32,
        nullifiers: &[Hash32],
        epoch_id: u64,
    ) -> FedResult<()> {
        let mut spent = wtx.open_table(SPENT_NULLIFIERS_TABLE).db_err()?;
        for nf in nullifiers {
            spent.insert((tree_id, nf.as_slice()), epoch_id).db_err()?;
        }
        Ok(())
    }

    pub fn record_htlc_preimages_in_wtx(
        wtx: &WriteTransaction,
        tree_id: u32,
        preimages: &[(Hash32, Hash32)],
    ) -> FedResult<()> {
        if preimages.is_empty() {
            return Ok(());
        }
        let mut tbl = wtx.open_table(HTLC_PREIMAGES_TABLE).db_err()?;
        for (nf, preimage) in preimages {
            tbl.insert((tree_id, nf.as_slice()), *preimage).db_err()?;
        }
        Ok(())
    }

    pub fn htlc_preimage_count_for_tree(&self, tree_id: u32) -> FedResult<usize> {
        let rtx = self.db.begin_read().db_err()?;
        let tbl = rtx.open_table(HTLC_PREIMAGES_TABLE).db_err()?;
        let mut count = 0usize;
        for item in tbl
            .range((tree_id, &[][..])..=(tree_id, &[0xffu8; 32][..]))
            .db_err()?
        {
            let _ = item.db_err()?;
            count += 1;
        }
        Ok(count)
    }

    /// Startup migration for in-place upgrades: if any non-terminal melts currently hold nullifiers
    /// in `PENDING_NULLIFIERS_TABLE` with empty `claimed_htlc_preimages` (serialized before this
    /// field existed), scan retained `BFT_LOG_TABLE` entries to backfill their verified HTLC
    /// claim preimages so confirming (or Path-B refunding) those pre-upgrade melts still discloses
    /// their preimages on `/v1/checkstate`.
    ///
    /// **Scope limitation:** Recovery depends on the original `BftAction::Melt` still being present
    /// in `BFT_LOG_TABLE`. Pre-upgrade pending HTLC-claim melts on single-node (non-BFT) federations
    /// or whose `BFT_LOG_TABLE` entry was already pruned cannot be backfilled and will confirm
    /// without disclosing a preimage.
    ///
    /// Fast O(1) no-op when `PENDING_NULLIFIERS_TABLE` is empty.
    pub fn backfill_pending_melt_htlc_preimages(&self) -> FedResult<usize> {
        let pending_quotes: BTreeSet<String> = {
            let rtx = self.db.begin_read().db_err()?;
            let pending_tbl = rtx.open_table(PENDING_NULLIFIERS_TABLE).db_err()?;
            let mut qids = BTreeSet::new();
            for item in pending_tbl.iter().db_err()? {
                let (_, val) = item.db_err()?;
                qids.insert(val.value().to_string());
            }
            if qids.is_empty() {
                return Ok(0);
            }
            let melts_tbl = rtx.open_table(MELTS_TABLE).db_err()?;
            let mut need_backfill = BTreeSet::new();
            for qid in qids {
                if let Some(rec) = Self::get_json_from_table::<&str, StoredMeltRecord, _>(
                    &melts_tbl,
                    qid.as_str(),
                    "melt record",
                )? {
                    if rec.claimed_htlc_preimages.is_empty()
                        && matches!(
                            rec.state,
                            MeltState::Pending | MeltState::AwaitingRefill | MeltState::Broadcast
                        )
                    {
                        need_backfill.insert(qid);
                    }
                }
            }
            need_backfill
        };

        if pending_quotes.is_empty() {
            return Ok(0);
        }

        let mut recovered: BTreeMap<String, Vec<(Hash32, Hash32)>> = BTreeMap::new();
        {
            let rtx = self.db.begin_read().db_err()?;
            let bft_tbl = rtx.open_table(BFT_LOG_TABLE).db_err()?;
            for item in bft_tbl.iter().db_err()? {
                let (_, val) = item.db_err()?;
                let entry: BftLogEntry = decode_json(val.value(), "bft log entry")?;
                if let BftAction::Melt { req } = entry.proposal.action {
                    if pending_quotes.contains(&req.quote_id) {
                        let pairs = crate::engine::extract_claimed_htlc_preimages(
                            &req.nullifiers,
                            &req.in_lock_hashes,
                            &req.lock_witnesses,
                        );
                        if !pairs.is_empty() {
                            recovered.insert(req.quote_id, pairs);
                        }
                    }
                }
            }
        }

        if recovered.is_empty() {
            return Ok(0);
        }

        let wtx = self.db.begin_write().db_err()?;
        let mut updated = 0usize;
        for (qid, pairs) in recovered {
            if let Some(mut rec) = Self::load_melt_in_wtx(&wtx, &qid)? {
                if rec.claimed_htlc_preimages.is_empty()
                    && matches!(
                        rec.state,
                        MeltState::Pending | MeltState::AwaitingRefill | MeltState::Broadcast
                    )
                {
                    rec.claimed_htlc_preimages = pairs;
                    Self::write_melt_in_wtx(&wtx, &rec)?;
                    updated += 1;
                }
            }
        }
        wtx.commit().db_err()?;
        Ok(updated)
    }

    pub fn lock_nullifiers_pending_in_wtx(
        wtx: &WriteTransaction,
        tree_id: u32,
        nullifiers: &[Hash32],
        melt_quote_id: &str,
    ) -> FedResult<()> {
        let mut pending = wtx.open_table(PENDING_NULLIFIERS_TABLE).db_err()?;
        for nf in nullifiers {
            pending
                .insert((tree_id, nf.as_slice()), melt_quote_id)
                .db_err()?;
        }
        Ok(())
    }

    pub fn unlock_pending_nullifiers_in_wtx(
        wtx: &WriteTransaction,
        tree_id: u32,
        nullifiers: &[Hash32],
    ) -> FedResult<()> {
        let mut pending = wtx.open_table(PENDING_NULLIFIERS_TABLE).db_err()?;
        for nf in nullifiers {
            pending.remove((tree_id, nf.as_slice())).db_err()?;
        }
        Ok(())
    }

    pub fn all_nullifiers_pending_for_quote(
        &self,
        tree_id: u32,
        nullifiers: &[Hash32],
        quote_id: &str,
    ) -> FedResult<bool> {
        let rtx = self.db.begin_read().db_err()?;
        let pending = rtx.open_table(PENDING_NULLIFIERS_TABLE).db_err()?;
        for nf in nullifiers {
            let Some(val) = pending.get((tree_id, nf.as_slice())).db_err()? else {
                return Ok(false);
            };
            if val.value() != quote_id {
                return Ok(false);
            }
        }
        Ok(!nullifiers.is_empty())
    }

    pub fn has_pending_nullifiers_for_tree(&self, tree_id: u32) -> FedResult<bool> {
        let rtx = self.db.begin_read().db_err()?;
        let pending = rtx.open_table(PENDING_NULLIFIERS_TABLE).db_err()?;
        let mut iter = pending
            .range((tree_id, &[][..])..=(tree_id, &[0xffu8; 32][..]))
            .db_err()?;
        Ok(iter.next().is_some())
    }

    // --- Deposits (`FED_DEPOSITS_TABLE`) ---

    pub fn write_deposit_in_wtx(
        wtx: &WriteTransaction,
        quote: &StoredDepositQuote,
    ) -> FedResult<()> {
        Self::put_json_in_wtx(
            wtx,
            FED_DEPOSITS_TABLE,
            quote.quote_id.as_str(),
            quote,
            "deposit quote",
        )?;
        let mut idx = wtx.open_table(UNPAID_DEPOSIT_EXPIRY_TABLE).db_err()?;
        if matches!(
            quote.state,
            MintQuoteState::Unpaid | MintQuoteState::SeenMempool
        ) {
            idx.insert((quote.expiry_unix, quote.quote_id.as_str()), ())
                .db_err()?;
        } else {
            idx.remove((quote.expiry_unix, quote.quote_id.as_str()))
                .db_err()?;
        }
        let mut paid_idx = wtx.open_table(PAID_UNISSUED_DEPOSITS_TABLE).db_err()?;
        if quote.state == MintQuoteState::Paid {
            paid_idx
                .insert(quote.quote_id.as_str(), quote.credited_grains)
                .db_err()?;
        } else {
            paid_idx.remove(quote.quote_id.as_str()).db_err()?;
        }
        Ok(())
    }

    pub fn load_deposit_in_wtx(
        wtx: &WriteTransaction,
        quote_id: &str,
    ) -> FedResult<Option<StoredDepositQuote>> {
        Self::get_json_in_wtx(wtx, FED_DEPOSITS_TABLE, quote_id, "deposit quote")
    }

    /// Deterministically transition all `Unpaid | SeenMempool` deposit quotes with
    /// `now_unix > expiry_unix` to `Expired` inside `wtx` (leaving `monitor_until_unix` intact).
    /// Uses `UNPAID_DEPOSIT_EXPIRY_TABLE` so cost is `O(expired)` rather than scanning all history.
    pub fn expire_unpaid_deposits_in_wtx(
        wtx: &WriteTransaction,
        now_unix: u64,
    ) -> FedResult<usize> {
        Self::expire_unpaid_quotes_in_wtx(
            wtx,
            UNPAID_DEPOSIT_EXPIRY_TABLE,
            now_unix,
            Self::load_deposit_in_wtx,
            |q| {
                matches!(
                    q.state,
                    MintQuoteState::Unpaid | MintQuoteState::SeenMempool
                ) && now_unix > q.expiry_unix
            },
            |q| q.state = MintQuoteState::Expired,
            Self::write_deposit_in_wtx,
        )
    }

    pub fn load_deposit(&self, quote_id: &str) -> FedResult<Option<StoredDepositQuote>> {
        self.get_json(FED_DEPOSITS_TABLE, quote_id, "deposit quote")
    }

    pub fn list_all_deposits(&self) -> FedResult<Vec<StoredDepositQuote>> {
        self.list_json(FED_DEPOSITS_TABLE, "deposit quote")
    }

    /// Returns `true` if any persisted deposit quote in `FED_DEPOSITS_TABLE` already uses `addr_hash` (C2).
    pub fn has_deposit_with_addr_hash(&self, addr_hash: &Hash32) -> FedResult<bool> {
        let rtx = self.db.begin_read().db_err()?;
        let tbl = rtx.open_table(FED_DEPOSITS_TABLE).db_err()?;
        for item in tbl.iter().db_err()? {
            let (_, val) = item.db_err()?;
            let probe: DepositAddrHashProbe = decode_json(val.value(), "deposit quote")?;
            if &probe.addr_hash == addr_hash {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Collect all `addr_hash`es currently assigned to deposit quotes in `FED_DEPOSITS_TABLE`
    /// in a single linear scan (avoids O(UTXOs × deposits) nested scans under engine lock).
    pub fn deposit_addr_hashes(&self) -> FedResult<BTreeSet<Hash32>> {
        let rtx = self.db.begin_read().db_err()?;
        let tbl = rtx.open_table(FED_DEPOSITS_TABLE).db_err()?;
        let mut out = BTreeSet::new();
        for item in tbl.iter().db_err()? {
            let (_, val) = item.db_err()?;
            let probe: DepositAddrHashProbe = decode_json(val.value(), "deposit quote")?;
            out.insert(probe.addr_hash);
        }
        Ok(out)
    }

    /// Count currently active (unpaid & unexpired) mint quotes (H1 HD-pool exhaustion cap).
    /// Counts both `Unpaid` and `SeenMempool` (pre-confirmation) via `UNPAID_DEPOSIT_EXPIRY_TABLE`
    /// in `O(active)` without decoding historical quotes.
    pub fn count_active_unpaid_deposits(&self, now_unix: u64) -> FedResult<usize> {
        self.count_expiry_index_from(UNPAID_DEPOSIT_EXPIRY_TABLE, now_unix)
    }

    /// Sum `(paid_unissued_grains, open_unpaid_grains)` at `now_unix` for enforcing
    /// `max_total_deposits_grains` deterministically in BFT validation:
    /// - `paid_unissued_grains`: `credited_grains` of quotes in `MintQuoteState::Paid` (confirmed on
    ///   L1, awaiting `/v1/mint/xsl` issuance), read from `PAID_UNISSUED_DEPOSITS_TABLE`.
    /// - `open_unpaid_grains`: `requested_amount_grains` of quotes in `Unpaid | SeenMempool` whose
    ///   `expiry_unix >= now_unix`, read through `UNPAID_DEPOSIT_EXPIRY_TABLE`.
    ///
    /// Cost is `O(paid_unissued + open_unpaid)` rather than a scan of all deposit history.
    pub fn sum_pending_deposit_obligations(&self, now_unix: u64) -> FedResult<(u64, u64)> {
        let rtx = self.db.begin_read().db_err()?;
        let mut paid_unissued = 0u64;
        for item in rtx
            .open_table(PAID_UNISSUED_DEPOSITS_TABLE)
            .db_err()?
            .iter()
            .db_err()?
        {
            let (_, credited) = item.db_err()?;
            paid_unissued = paid_unissued.saturating_add(credited.value());
        }
        let deposits = rtx.open_table(FED_DEPOSITS_TABLE).db_err()?;
        let idx = rtx.open_table(UNPAID_DEPOSIT_EXPIRY_TABLE).db_err()?;
        let mut open_unpaid = 0u64;
        for item in idx.range((now_unix, "")..).db_err()? {
            let (key, _) = item.db_err()?;
            let (_, quote_id) = key.value();
            let Some(raw) = deposits.get(quote_id).db_err()? else {
                continue;
            };
            let probe: DepositObligationProbe = decode_json(raw.value(), "deposit quote")?;
            // Re-check state and expiry so a stale index entry can never inflate the total.
            if matches!(
                probe.state,
                MintQuoteState::Unpaid | MintQuoteState::SeenMempool
            ) && probe.expiry_unix >= now_unix
            {
                open_unpaid = open_unpaid.saturating_add(probe.requested_amount_grains);
            }
        }
        Ok((paid_unissued, open_unpaid))
    }

    pub fn count_active_unpaid_melts(&self, now_unix: u64) -> FedResult<usize> {
        self.count_expiry_index_from(UNPAID_MELT_EXPIRY_TABLE, now_unix)
    }

    /// Count active unpaid melt quotes targeting a specific recipient `addr_hash` (M-02).
    /// Scans ONLY the active `UNPAID_MELT_EXPIRY_TABLE` range (`>= now_unix`), bounded by
    /// `max_active_unpaid_melt_quotes`.
    pub fn count_active_unpaid_melts_for_addr(
        &self,
        now_unix: u64,
        addr_hash: &Hash32,
    ) -> FedResult<usize> {
        #[derive(Deserialize)]
        struct MeltAddrProbe {
            state: MeltState,
            expiry_unix: u64,
            recipient_addr_hash: Hash32,
        }
        let rtx = self.db.begin_read().db_err()?;
        let melts = rtx.open_table(MELTS_TABLE).db_err()?;
        let idx = rtx.open_table(UNPAID_MELT_EXPIRY_TABLE).db_err()?;
        let mut count = 0usize;
        for item in idx.range((now_unix, "")..).db_err()? {
            let (key, _) = item.db_err()?;
            let (_, quote_id) = key.value();
            let Some(raw) = melts.get(quote_id).db_err()? else {
                continue;
            };
            let probe: MeltAddrProbe = decode_json(raw.value(), "melt quote")?;
            if probe.state == MeltState::Unpaid
                && probe.expiry_unix >= now_unix
                && &probe.recipient_addr_hash == addr_hash
            {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Return the earliest `expiry_unix` among currently indexed unpaid melt quotes (if any),
    /// enabling stale-clock wall-time expiry detection and accurate `Retry-After` hints (M-02).
    pub fn earliest_unpaid_melt_expiry(&self) -> FedResult<Option<u64>> {
        let rtx = self.db.begin_read().db_err()?;
        let idx = rtx.open_table(UNPAID_MELT_EXPIRY_TABLE).db_err()?;
        if let Some(item) = idx.iter().db_err()?.next() {
            let (key, _) = item.db_err()?;
            let (expiry_unix, _) = key.value();
            return Ok(Some(expiry_unix));
        }
        Ok(None)
    }

    /// Return the earliest `expiry_unix` among currently indexed unpaid mint quotes (if any).
    pub fn earliest_unpaid_deposit_expiry(&self) -> FedResult<Option<u64>> {
        let rtx = self.db.begin_read().db_err()?;
        let idx = rtx.open_table(UNPAID_DEPOSIT_EXPIRY_TABLE).db_err()?;
        if let Some(item) = idx.iter().db_err()?.next() {
            let (key, _) = item.db_err()?;
            let (expiry_unix, _) = key.value();
            return Ok(Some(expiry_unix));
        }
        Ok(None)
    }

    fn deposit_outpoint_key(txid: &Hash32, out_index: u32) -> [u8; 36] {
        let mut key = [0u8; 36];
        key[..32].copy_from_slice(txid);
        key[32..].copy_from_slice(&out_index.to_le_bytes());
        key
    }

    /// Check whether L1 outpoint `(txid, out_index)` has already been credited to a mint quote (C2).
    pub fn is_deposit_outpoint_credited(
        &self,
        txid: &Hash32,
        out_index: u32,
    ) -> FedResult<Option<String>> {
        let rtx = self.db.begin_read().db_err()?;
        let tbl = rtx.open_table(CREDITED_DEPOSIT_OUTPOINTS_TABLE).db_err()?;
        let key = Self::deposit_outpoint_key(txid, out_index);
        let guard = tbl.get(key.as_slice()).db_err()?;
        Ok(guard.map(|g| g.value().to_string()))
    }

    /// Check whether a `GovernanceCert` digest has already been committed (#9 replay protection).
    pub fn is_gov_cert_used(&self, cert_digest: &Hash32) -> FedResult<bool> {
        let rtx = self.db.begin_read().db_err()?;
        let tbl = rtx.open_table(USED_GOV_CERTS_TABLE).db_err()?;
        Ok(tbl.get(cert_digest).db_err()?.is_some())
    }

    /// Atomically record `cert_digest -> committed_epoch_seq` in `USED_GOV_CERTS_TABLE`,
    /// rejecting any replay of a previously committed governance certificate (#9).
    pub fn mark_gov_cert_used_in_wtx(
        wtx: &WriteTransaction,
        cert_digest: &Hash32,
        committed_epoch_seq: u64,
    ) -> FedResult<()> {
        let mut tbl = wtx.open_table(USED_GOV_CERTS_TABLE).db_err()?;
        if tbl.get(cert_digest).db_err()?.is_some() {
            return Err(FedError::InvalidRequest(
                "governance certificate already used".into(),
            ));
        }
        tbl.insert(cert_digest, committed_epoch_seq).db_err()?;
        Ok(())
    }

    /// Atomically record credited L1 outpoints `(txid, out_index) -> quote_id` in
    /// `CREDITED_DEPOSIT_OUTPOINTS_TABLE`, rejecting any duplicate credit attempt (C2).
    pub fn mark_deposit_outpoints_credited_in_wtx(
        wtx: &WriteTransaction,
        outpoints: &[(Hash32, u32)],
        quote_id: &str,
    ) -> FedResult<()> {
        let mut tbl = wtx.open_table(CREDITED_DEPOSIT_OUTPOINTS_TABLE).db_err()?;
        for &(txid, out_index) in outpoints {
            let key = Self::deposit_outpoint_key(&txid, out_index);
            if let Some(existing) = tbl.get(key.as_slice()).db_err()? {
                if existing.value() != quote_id {
                    return Err(FedError::Conflict(format!(
                        "L1 deposit outpoint {}:{} already credited to quote {}",
                        hex::encode(txid),
                        out_index,
                        existing.value()
                    )));
                }
            }
            tbl.insert(key.as_slice(), quote_id).db_err()?;
        }
        Ok(())
    }

    // --- Melts (`MELTS_TABLE`) ---

    pub fn write_melt_in_wtx(wtx: &WriteTransaction, melt: &StoredMeltRecord) -> FedResult<()> {
        Self::put_json_in_wtx(
            wtx,
            MELTS_TABLE,
            melt.quote_id.as_str(),
            melt,
            "melt record",
        )?;
        let mut idx = wtx.open_table(UNPAID_MELT_EXPIRY_TABLE).db_err()?;
        if melt.state == MeltState::Unpaid {
            idx.insert((melt.expiry_unix, melt.quote_id.as_str()), ())
                .db_err()?;
        } else {
            idx.remove((melt.expiry_unix, melt.quote_id.as_str()))
                .db_err()?;
        }
        Ok(())
    }

    pub fn load_melt_in_wtx(
        wtx: &WriteTransaction,
        quote_id: &str,
    ) -> FedResult<Option<StoredMeltRecord>> {
        Self::get_json_in_wtx(wtx, MELTS_TABLE, quote_id, "melt record")
    }

    /// Deterministically transition all `Unpaid` melt quotes with `now_unix > expiry_unix` to
    /// `Expired` inside `wtx`.
    /// Uses `UNPAID_MELT_EXPIRY_TABLE` so cost is `O(expired)` rather than scanning all history.
    pub fn expire_unpaid_melts_in_wtx(wtx: &WriteTransaction, now_unix: u64) -> FedResult<usize> {
        Self::expire_unpaid_quotes_in_wtx(
            wtx,
            UNPAID_MELT_EXPIRY_TABLE,
            now_unix,
            Self::load_melt_in_wtx,
            |m| m.state == MeltState::Unpaid && now_unix > m.expiry_unix,
            |m| m.state = MeltState::Expired,
            Self::write_melt_in_wtx,
        )
    }

    pub fn load_melt(&self, quote_id: &str) -> FedResult<Option<StoredMeltRecord>> {
        self.get_json(MELTS_TABLE, quote_id, "melt record")
    }

    pub fn list_all_melts(&self) -> FedResult<Vec<StoredMeltRecord>> {
        self.list_json(MELTS_TABLE, "melt record")
    }

    // --- Idempotency tables (`SWAP_IDEMPOTENCY_TABLE` & `MELT_IDEMPOTENCY_TABLE`) ---

    pub fn swap_req_key(request_id: &str) -> String {
        format!("req:{request_id}")
    }

    pub fn swap_nf_key(in_tree_id: u32, nf0: &Hash32) -> String {
        format!("nf:{in_tree_id}:{}", hex::encode(nf0))
    }

    fn encode_swap_idempotency(entry: &StoredSwapIdempotency) -> FedResult<Vec<u8>> {
        let compact = CompactStoredSwapIdempotency {
            request_hash: entry.request_hash,
            response: CompactSwapResponse::from(&entry.response),
        };
        encode_json(&compact, "swap idempotency")
    }

    fn decode_swap_idempotency(bytes: &[u8]) -> FedResult<StoredSwapIdempotency> {
        let compact: CompactStoredSwapIdempotency = decode_json(bytes, "swap idempotency")?;
        Ok(StoredSwapIdempotency {
            request_hash: compact.request_hash,
            response: compact.response.into(),
        })
    }

    fn encode_idempotency_ptr(request_id: &str) -> Vec<u8> {
        let mut buf = Vec::with_capacity(IDEMPOTENCY_PTR_PREFIX.len() + request_id.len());
        buf.extend_from_slice(IDEMPOTENCY_PTR_PREFIX);
        buf.extend_from_slice(request_id.as_bytes());
        buf
    }

    fn decode_idempotency_ptr(bytes: &[u8]) -> Option<&str> {
        bytes
            .strip_prefix(IDEMPOTENCY_PTR_PREFIX)
            .and_then(|rest| std::str::from_utf8(rest).ok())
    }

    fn resolve_idempotency_entry<T, Tbl, F>(
        tbl: &Tbl,
        request_id: &str,
        in_tree_id: u32,
        nf0: &Hash32,
        decode: F,
    ) -> FedResult<Option<(T, IdempotencyMatchKind)>>
    where
        Tbl: ReadableTable<&'static str, &'static [u8]>,
        F: Fn(&[u8]) -> FedResult<T>,
    {
        if let Some(guard) = tbl.get(Self::swap_req_key(request_id).as_str()).db_err()? {
            return Ok(Some((
                decode(guard.value())?,
                IdempotencyMatchKind::RequestId,
            )));
        }
        if let Some(guard) = tbl
            .get(Self::swap_nf_key(in_tree_id, nf0).as_str())
            .db_err()?
        {
            if let Some(target_req_id) = Self::decode_idempotency_ptr(guard.value()) {
                let target_key = Self::swap_req_key(target_req_id);
                if let Some(target_guard) = tbl.get(target_key.as_str()).db_err()? {
                    return Ok(Some((
                        decode(target_guard.value())?,
                        IdempotencyMatchKind::Nullifier0,
                    )));
                }
                return Ok(None);
            }
            return Ok(Some((
                decode(guard.value())?,
                IdempotencyMatchKind::Nullifier0,
            )));
        }
        Ok(None)
    }

    pub fn load_swap_idempotency_in_wtx(
        wtx: &WriteTransaction,
        request_id: &str,
        in_tree_id: u32,
        nf0: &Hash32,
    ) -> FedResult<Option<StoredSwapIdempotency>> {
        let tbl = wtx.open_table(SWAP_IDEMPOTENCY_TABLE).db_err()?;
        Ok(Self::resolve_idempotency_entry(
            &tbl,
            request_id,
            in_tree_id,
            nf0,
            Self::decode_swap_idempotency,
        )?
        .map(|(entry, _)| entry))
    }

    pub fn load_swap_idempotency_with_match(
        &self,
        request_id: &str,
        in_tree_id: u32,
        nf0: &Hash32,
    ) -> FedResult<Option<(StoredSwapIdempotency, IdempotencyMatchKind)>> {
        let rtx = self.db.begin_read().db_err()?;
        let tbl = rtx.open_table(SWAP_IDEMPOTENCY_TABLE).db_err()?;
        Self::resolve_idempotency_entry(
            &tbl,
            request_id,
            in_tree_id,
            nf0,
            Self::decode_swap_idempotency,
        )
    }

    pub fn load_swap_idempotency(
        &self,
        request_id: &str,
        in_tree_id: u32,
        nf0: &Hash32,
    ) -> FedResult<Option<StoredSwapIdempotency>> {
        Ok(self
            .load_swap_idempotency_with_match(request_id, in_tree_id, nf0)?
            .map(|(entry, _)| entry))
    }

    pub fn write_swap_idempotency_in_wtx(
        wtx: &WriteTransaction,
        request_id: &str,
        in_tree_id: u32,
        nf0: &Hash32,
        entry: &StoredSwapIdempotency,
    ) -> FedResult<()> {
        let bytes = Self::encode_swap_idempotency(entry)?;
        let ptr = Self::encode_idempotency_ptr(request_id);
        {
            let mut tbl = wtx.open_table(SWAP_IDEMPOTENCY_TABLE).db_err()?;
            tbl.insert(Self::swap_req_key(request_id).as_str(), bytes.as_slice())
                .db_err()?;
            // Store only a compact `ptr:<request_id>` under the secondary nullifier key instead
            // of duplicating the full SwapResponse + ML-DSA-65 signatures twice on disk.
            tbl.insert(Self::swap_nf_key(in_tree_id, nf0).as_str(), ptr.as_slice())
                .db_err()?;
        }
        {
            let mut exp_val = [0u8; 36];
            exp_val[..4].copy_from_slice(&in_tree_id.to_le_bytes());
            exp_val[4..].copy_from_slice(nf0);
            wtx.open_table(SWAP_IDEMPOTENCY_EXPIRY_TABLE)
                .db_err()?
                .insert((entry.response.epoch_timestamp, request_id), &exp_val[..])
                .db_err()?;
        }
        Ok(())
    }

    /// Prune expired `SWAP_IDEMPOTENCY_TABLE` entries whose `epoch_timestamp <= cutoff_ts` in
    /// `O(expired)` time via `SWAP_IDEMPOTENCY_EXPIRY_TABLE`, deleting each `req:<id>`, its
    /// `nf:<tree>:<nf0>` pointer (when still pointing to `<id>`), and its expiry index row.
    pub fn prune_swap_idempotency_older_than(
        &self,
        cutoff_ts: u64,
        max_delete: usize,
    ) -> FedResult<usize> {
        if max_delete == 0 {
            return Ok(0);
        }
        let mut expired: Vec<(u64, String, u32, Hash32)> = Vec::new();
        {
            let rtx = self.db.begin_read().db_err()?;
            let exp_tbl = rtx.open_table(SWAP_IDEMPOTENCY_EXPIRY_TABLE).db_err()?;
            for item in exp_tbl
                .range((0u64, "")..=(cutoff_ts, "\u{10ffff}"))
                .db_err()?
            {
                if expired.len() >= max_delete {
                    break;
                }
                let (k, val) = item.db_err()?;
                let (ts, req_id) = k.value();
                if ts > cutoff_ts {
                    break;
                }
                let raw = val.value();
                if raw.len() == 36 {
                    let in_tree_id = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                    let mut nf0 = [0u8; 32];
                    nf0.copy_from_slice(&raw[4..36]);
                    expired.push((ts, req_id.to_string(), in_tree_id, nf0));
                }
            }
        }

        if expired.is_empty() {
            return Ok(0);
        }

        let wtx = self.begin_write()?;
        {
            let mut tbl = wtx.open_table(SWAP_IDEMPOTENCY_TABLE).db_err()?;
            let mut exp_tbl = wtx.open_table(SWAP_IDEMPOTENCY_EXPIRY_TABLE).db_err()?;
            for (ts, req_id, in_tree_id, nf0) in &expired {
                tbl.remove(Self::swap_req_key(req_id).as_str()).db_err()?;
                let nf_key = Self::swap_nf_key(*in_tree_id, nf0);
                let remove_nf = tbl
                    .get(nf_key.as_str())
                    .db_err()?
                    .map(|g| {
                        Self::decode_idempotency_ptr(g.value())
                            .map(|ptr_id| ptr_id == req_id.as_str())
                            .unwrap_or(true)
                    })
                    .unwrap_or(false);
                if remove_nf {
                    tbl.remove(nf_key.as_str()).db_err()?;
                }
                exp_tbl.remove((*ts, req_id.as_str())).db_err()?;
            }
        }
        wtx.commit().db_err()?;
        Ok(expired.len())
    }

    pub fn load_melt_idempotency_with_match(
        &self,
        request_id: &str,
        in_tree_id: u32,
        nf0: &Hash32,
    ) -> FedResult<Option<(StoredMeltIdempotency, IdempotencyMatchKind)>> {
        let rtx = self.db.begin_read().db_err()?;
        let tbl = rtx.open_table(MELT_IDEMPOTENCY_TABLE).db_err()?;
        Self::resolve_idempotency_entry(&tbl, request_id, in_tree_id, nf0, |bytes| {
            decode_json(bytes, "melt idempotency")
        })
    }

    pub fn load_melt_idempotency(
        &self,
        request_id: &str,
        in_tree_id: u32,
        nf0: &Hash32,
    ) -> FedResult<Option<StoredMeltIdempotency>> {
        Ok(self
            .load_melt_idempotency_with_match(request_id, in_tree_id, nf0)?
            .map(|(entry, _)| entry))
    }

    pub fn write_melt_idempotency_in_wtx(
        wtx: &WriteTransaction,
        request_id: &str,
        in_tree_id: u32,
        nf0: &Hash32,
        entry: &StoredMeltIdempotency,
    ) -> FedResult<()> {
        let bytes = encode_json(entry, "melt idempotency")?;
        let ptr = Self::encode_idempotency_ptr(request_id);
        let mut tbl = wtx.open_table(MELT_IDEMPOTENCY_TABLE).db_err()?;
        tbl.insert(Self::swap_req_key(request_id).as_str(), bytes.as_slice())
            .db_err()?;
        tbl.insert(Self::swap_nf_key(in_tree_id, nf0).as_str(), ptr.as_slice())
            .db_err()?;
        Ok(())
    }

    /// Remove ONLY the secondary `(in_tree_id, nullifiers[0])` lookup key from
    /// `MELT_IDEMPOTENCY_TABLE` when a timed-out melt recovers via Path A (clean un-spend),
    /// keeping `req:<request_id>` cached so retries of the old `request_id` still return
    /// `Refunded` while allowing the un-spent note to be melted again under a new `request_id`.
    pub fn remove_melt_nullifier_idempotency_in_wtx(
        wtx: &WriteTransaction,
        in_tree_id: u32,
        nf0: &Hash32,
    ) -> FedResult<()> {
        wtx.open_table(MELT_IDEMPOTENCY_TABLE)
            .db_err()?
            .remove(Self::swap_nf_key(in_tree_id, nf0).as_str())
            .db_err()?;
        Ok(())
    }

    fn has_inflight_melts_in_table<Tbl>(tbl: &Tbl, tree_id: u32) -> FedResult<bool>
    where
        Tbl: ReadableTable<&'static str, &'static [u8]>,
    {
        for item in tbl.iter().db_err()? {
            let (_, val) = item.db_err()?;
            let probe: MeltTreeProbe = decode_json(val.value(), "melt record")?;
            if matches!(
                probe.state,
                MeltState::Pending | MeltState::AwaitingRefill | MeltState::Broadcast
            ) && probe.out_tree_id == Some(tree_id)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Read-only check returning `true` if any in-flight melt (`Pending | AwaitingRefill | Broadcast`)
    /// targets `tree_id` for its held change/refund commitments.
    pub fn has_inflight_melts_targeting_tree(&self, tree_id: u32) -> FedResult<bool> {
        let rtx = self.db.begin_read().db_err()?;
        let tbl = rtx.open_table(MELTS_TABLE).db_err()?;
        Self::has_inflight_melts_in_table(&tbl, tree_id)
    }

    /// Returns `true` if any in-flight melt (`Pending | AwaitingRefill | Broadcast`) targets
    /// `tree_id` for its held change/refund commitments, preventing premature tree retirement.
    pub fn has_inflight_melts_targeting_tree_in_wtx(
        wtx: &WriteTransaction,
        tree_id: u32,
    ) -> FedResult<bool> {
        let tbl = wtx.open_table(MELTS_TABLE).db_err()?;
        Self::has_inflight_melts_in_table(&tbl, tree_id)
    }

    // --- Recovery Hints (`RECOVERY_HINTS_TABLE`) ---

    pub fn write_recovery_hints_in_wtx(
        wtx: &WriteTransaction,
        tree_id: u32,
        entries: &[(u32, RecoveryHintEnvelope)],
    ) -> FedResult<()> {
        let mut tbl = wtx.open_table(RECOVERY_HINTS_TABLE).db_err()?;
        for (leaf_index, hint) in entries {
            let rec = StoredRecoveryHint {
                leaf_index: *leaf_index,
                ciphertext: hint.ciphertext.clone(),
            };
            let bytes = encode_json(&rec, "recovery hint")?;
            tbl.insert((tree_id, hint.tag.as_slice()), bytes.as_slice())
                .db_err()?;
        }
        Ok(())
    }

    pub fn lookup_recovery_hints(&self, hint_tags: &[HintTag]) -> FedResult<Vec<RestoreHintEntry>> {
        let rtx = self.db.begin_read().db_err()?;
        let meta_tbl = rtx.open_table(MERKLE_TREE_META_TABLE).db_err()?;
        let mut live_tree_ids = Vec::new();
        for item in meta_tbl.iter().db_err()? {
            let (k, val) = item.db_err()?;
            let probe: TreeStateProbe = decode_json(val.value(), "tree meta")?;
            if probe.state != TreeState::Pruned {
                live_tree_ids.push(k.value());
            }
        }
        let tbl = rtx.open_table(RECOVERY_HINTS_TABLE).db_err()?;
        let mut out = Vec::new();
        for tag in hint_tags {
            for &tree_id in &live_tree_ids {
                if let Some(guard) = tbl.get((tree_id, tag.as_slice())).db_err()? {
                    let rec: StoredRecoveryHint = decode_json(guard.value(), "recovery hint")?;
                    out.push(RestoreHintEntry {
                        tag: *tag,
                        tree_id,
                        leaf_index: rec.leaf_index,
                        ciphertext: rec.ciphertext,
                    });
                }
            }
        }
        Ok(out)
    }

    // --- Vault UTXOs, in-flight melt batches & isolated hot signer state (`VAULT_UTXOS_TABLE`) ---

    fn utxo_key(op: &OutPoint) -> String {
        format!("utxo:{}:{}:{}", op.height, op.tx_index, op.out_index)
    }

    fn batch_key(batch_id: &str) -> String {
        format!("batch:{batch_id}")
    }

    pub fn write_hot_signer_in_wtx(
        wtx: &WriteTransaction,
        signer: &IsolatedHotSigner,
    ) -> FedResult<()> {
        Self::put_json_in_wtx(
            wtx,
            VAULT_UTXOS_TABLE,
            VAULT_KEY_HOT_SIGNER,
            signer,
            "hot signer",
        )
    }

    pub fn load_hot_signer(&self) -> FedResult<Option<IsolatedHotSigner>> {
        self.get_json(VAULT_UTXOS_TABLE, VAULT_KEY_HOT_SIGNER, "hot signer")
    }

    pub fn write_vault_utxo_in_wtx(wtx: &WriteTransaction, rec: &VaultUtxoRecord) -> FedResult<()> {
        Self::put_json_in_wtx(
            wtx,
            VAULT_UTXOS_TABLE,
            Self::utxo_key(&rec.outpoint).as_str(),
            rec,
            "vault utxo",
        )
    }

    pub fn remove_vault_utxo_in_wtx(wtx: &WriteTransaction, op: &OutPoint) -> FedResult<()> {
        wtx.open_table(VAULT_UTXOS_TABLE)
            .db_err()?
            .remove(Self::utxo_key(op).as_str())
            .db_err()?;
        Ok(())
    }

    /// Release `reserved_by_batch` on any vault UTXO still reserved by `batch_id` (e.g., when
    /// an anti-zombie self-spend only consumed one input of a multi-input refunded batch).
    pub fn release_batch_utxo_reservations_in_wtx(
        wtx: &WriteTransaction,
        batch_id: &str,
    ) -> FedResult<()> {
        let mut to_update: Vec<(String, Vec<u8>)> = Vec::new();
        {
            let tbl = wtx.open_table(VAULT_UTXOS_TABLE).db_err()?;
            for item in tbl.range("utxo:".."utxo;").db_err()? {
                let (k, v) = item.db_err()?;
                let mut rec: VaultUtxoRecord = decode_json(v.value(), "vault utxo")?;
                if rec.reserved_by_batch.as_deref() == Some(batch_id) {
                    rec.reserved_by_batch = None;
                    to_update.push((k.value().to_string(), encode_json(&rec, "vault utxo")?));
                }
            }
        }
        if !to_update.is_empty() {
            let mut tbl = wtx.open_table(VAULT_UTXOS_TABLE).db_err()?;
            for (k, bytes) in to_update {
                tbl.insert(k.as_str(), bytes.as_slice()).db_err()?;
            }
        }
        Ok(())
    }

    pub fn list_vault_utxos(&self) -> FedResult<Vec<VaultUtxoRecord>> {
        let mut out: Vec<VaultUtxoRecord> =
            self.list_json_str_range(VAULT_UTXOS_TABLE, "utxo:".."utxo;", "vault utxo")?;
        out.sort_by_key(|u| u.outpoint);
        Ok(out)
    }

    pub fn write_melt_batch_in_wtx(
        wtx: &WriteTransaction,
        batch: &StoredMeltBatch,
    ) -> FedResult<()> {
        Self::put_json_in_wtx(
            wtx,
            VAULT_UTXOS_TABLE,
            Self::batch_key(&batch.batch_id).as_str(),
            batch,
            "melt batch",
        )
    }

    fn transfer_key(transfer_id: &str) -> String {
        format!("transfer:{transfer_id}")
    }

    pub fn write_vault_transfer_in_wtx(
        wtx: &WriteTransaction,
        transfer: &StoredVaultTransfer,
    ) -> FedResult<()> {
        Self::put_json_in_wtx(
            wtx,
            VAULT_UTXOS_TABLE,
            Self::transfer_key(&transfer.transfer_id).as_str(),
            transfer,
            "vault transfer",
        )
    }

    pub fn list_vault_transfers(&self) -> FedResult<Vec<StoredVaultTransfer>> {
        let mut out: Vec<StoredVaultTransfer> = self.list_json_str_range(
            VAULT_UTXOS_TABLE,
            "transfer:".."transfer;",
            "vault transfer",
        )?;
        out.sort_by(|a, b| a.transfer_id.cmp(&b.transfer_id));
        Ok(out)
    }

    pub fn load_melt_batch_in_wtx(
        wtx: &WriteTransaction,
        batch_id: &str,
    ) -> FedResult<Option<StoredMeltBatch>> {
        Self::get_json_in_wtx(
            wtx,
            VAULT_UTXOS_TABLE,
            Self::batch_key(batch_id).as_str(),
            "melt batch",
        )
    }

    pub fn load_melt_batch(&self, batch_id: &str) -> FedResult<Option<StoredMeltBatch>> {
        self.get_json(
            VAULT_UTXOS_TABLE,
            Self::batch_key(batch_id).as_str(),
            "melt batch",
        )
    }

    pub fn list_melt_batches(&self) -> FedResult<Vec<StoredMeltBatch>> {
        let mut out: Vec<StoredMeltBatch> =
            self.list_json_str_range(VAULT_UTXOS_TABLE, "batch:".."batch;", "melt batch")?;
        out.sort_by(|a, b| a.batch_id.cmp(&b.batch_id));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple_cash_core::{verify_merkle_path, IncrementalMerkleTree};

    fn test_deposit(i: u32, state: MintQuoteState, expiry_unix: u64) -> StoredDepositQuote {
        StoredDepositQuote {
            quote_id: format!("mq_{i:04}"),
            tier: VaultTier::HotPayoutPool,
            derivation_index: i,
            address: format!("addr_{i}"),
            addr_hash: [i as u8; 32],
            requested_amount_grains: 10_000 + u64::from(i) * 7,
            credited_grains: 20_000 + u64::from(i) * 13,
            confirmations: 0,
            required_confirmations: 6,
            state,
            created_unix: 1_000,
            expiry_unix,
            monitor_until_unix: expiry_unix + 2_592_000,
            l1_txid: None,
            used_fast_confirmations: false,
            fast_reorg_absorbed: false,
            issued_request_hash: None,
            issued_response: None,
            claim_pubkey: None,
            guardian_sigs: Vec::new(),
            credited_l1_txids: Vec::new(),
            additional_quote_ids: Vec::new(),
        }
    }

    /// Reference implementation: the full-table scan the indexed sum replaced.
    fn brute_force_obligations(store: &FedStorage, now_unix: u64) -> (u64, u64) {
        let mut paid = 0u64;
        let mut open = 0u64;
        for q in store.list_all_deposits().unwrap() {
            match q.state {
                MintQuoteState::Paid => paid += q.credited_grains,
                MintQuoteState::Unpaid | MintQuoteState::SeenMempool
                    if q.expiry_unix >= now_unix =>
                {
                    open += q.requested_amount_grains
                }
                _ => {}
            }
        }
        (paid, open)
    }

    #[test]
    fn pending_deposit_obligations_match_full_scan_and_backfill_on_upgrade() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("federation.redb");
        let now = 5_000u64;
        {
            let store = FedStorage::open(&path).unwrap();
            let states = [
                MintQuoteState::Unpaid,
                MintQuoteState::SeenMempool,
                MintQuoteState::Paid,
                MintQuoteState::Issued,
                MintQuoteState::Expired,
                MintQuoteState::DoubleSpendDetected,
            ];
            let wtx = store.begin_write().unwrap();
            for i in 0..36u32 {
                let expiry = if i % 2 == 0 { now + 100 } else { now - 100 };
                let q = test_deposit(i, states[i as usize % states.len()], expiry);
                FedStorage::write_deposit_in_wtx(&wtx, &q).unwrap();
            }
            // Lifecycle transitions must keep the index in step: Unpaid -> Paid -> Issued, and
            // Paid -> credited amount growing on a top-up.
            let mut q = test_deposit(100, MintQuoteState::Unpaid, now + 100);
            FedStorage::write_deposit_in_wtx(&wtx, &q).unwrap();
            q.state = MintQuoteState::Paid;
            FedStorage::write_deposit_in_wtx(&wtx, &q).unwrap();
            q.state = MintQuoteState::Issued;
            FedStorage::write_deposit_in_wtx(&wtx, &q).unwrap();
            let mut topped = test_deposit(101, MintQuoteState::Paid, now + 100);
            FedStorage::write_deposit_in_wtx(&wtx, &topped).unwrap();
            topped.credited_grains += 55_555;
            FedStorage::write_deposit_in_wtx(&wtx, &topped).unwrap();
            wtx.commit().unwrap();

            let expected = brute_force_obligations(&store, now);
            assert!(expected.0 > 0 && expected.1 > 0);
            assert_eq!(
                store.sum_pending_deposit_obligations(now).unwrap(),
                expected
            );
            assert_eq!(
                store.sum_pending_deposit_obligations(now + 1_000).unwrap(),
                brute_force_obligations(&store, now + 1_000)
            );

            // Simulate a database written before the index existed.
            let wtx = store.begin_write().unwrap();
            wtx.delete_table(PAID_UNISSUED_DEPOSITS_TABLE).unwrap();
            wtx.open_table(FED_META_TABLE)
                .unwrap()
                .remove(META_KEY_PAID_UNISSUED_IDX_V1)
                .unwrap();
            wtx.commit().unwrap();
        }
        let store = FedStorage::open(&path).unwrap();
        assert_eq!(
            store.sum_pending_deposit_obligations(now).unwrap(),
            brute_force_obligations(&store, now)
        );
    }

    #[test]
    fn redb_sparse_merkle_matches_core_incremental_tree_bit_for_bit() {
        let store = FedStorage::in_memory().unwrap();
        let mut mem_tree = IncrementalMerkleTree::new(0);

        let wtx = store.begin_write().unwrap();
        FedStorage::write_tree_meta(&wtx, &StoredTreeMeta::new_active(0, 0)).unwrap();
        let cms: Vec<Hash32> = (0u8..25).map(|i| [i + 1; 32]).collect();
        let (indices, meta) = FedStorage::append_commitments_in_wtx(&wtx, 0, &cms).unwrap();
        wtx.commit().unwrap();

        let mem_indices = mem_tree.append_batch(&cms).unwrap();
        assert_eq!(indices, mem_indices);
        assert_eq!(meta.current_root, mem_tree.root());
        assert_eq!(meta.leaf_count, 25);

        for (i, cm) in cms.iter().enumerate() {
            let (siblings, loaded_meta) = store.read_merkle_path(0, i as u32).unwrap();
            let arr: [Hash32; TREE_DEPTH] = siblings.try_into().unwrap();
            assert!(verify_merkle_path(
                cm,
                i as u32,
                &arr,
                &loaded_meta.current_root
            ));
            assert_eq!(
                arr.as_slice(),
                mem_tree.proof(i as u32).unwrap().siblings.as_slice()
            );
        }

        // Verify bucketed subtree export matches core IncrementalMerkleTree.
        let (leaves, upper, _) = store.read_merkle_subtree(0, 0, 10).unwrap();
        let (core_leaves, core_upper) = mem_tree.export_leaf_bucket(0, 10).unwrap();
        assert_eq!(leaves, core_leaves);
        assert_eq!(upper, core_upper);
    }
}
