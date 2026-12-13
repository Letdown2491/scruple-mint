//! 100% ACID persistence layer backed by pure-Rust `redb` per SIP-0002 v1.1 §5.3.
//!
//! All state transitions execute inside a single `redb::WriteTransaction`, guaranteeing
//! crash-atomic updates across Merkle tree nodes, nullifier partitions, deposits, melts,
//! idempotency caches, recovery hints, and Hot/Cold vault UTXOs.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use redb::backends::InMemoryBackend;
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition, WriteTransaction};
use serde::{Deserialize, Serialize};

use scruple_cash_core::serde_hex::hex32;
use scruple_cash_core::{
    empty_roots, merkle_leaf_hash, merkle_node_hash, FederationStatus, GuardianSignature, Hash32,
    HintTag, MeltSpeed, MeltState, MintQuote, MintQuoteState, MintResponse, NullifierState,
    RecoveryHintEnvelope, RestoreHintEntry, RetiredTreeInfo, SwapResponse, TreeState,
    MAX_TREE_LEAVES, ROLLING_ROOT_WINDOW, TREE_DEPTH,
};

use crate::distributed::{b64_bytes, BftLogEntry, BftReplicaState};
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
pub const MERKLE_TREES_TABLE: TableDefinition<(u32, u8, u32), [u8; 32]> =
    TableDefinition::new("MERKLE_TREES_TABLE");
pub const MERKLE_TREE_META_TABLE: TableDefinition<u32, &[u8]> =
    TableDefinition::new("MERKLE_TREE_META_TABLE");
pub const SPENT_NULLIFIERS_TABLE: TableDefinition<(u32, &[u8]), u64> =
    TableDefinition::new("SPENT_NULLIFIERS_TABLE");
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
    /// ML-DSA-65 quorum signatures attesting `(fed_id, quote_id, address, amount_grains, expiry_unix)` (C7).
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

/// ACID `redb`-backed federation storage handle.
pub struct FedStorage {
    db: Database,
}

impl std::fmt::Debug for FedStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FedStorage").finish()
    }
}

impl FedStorage {
    /// Open or create a persistent on-disk `redb` database at `path`.
    pub fn open(path: impl AsRef<Path>) -> FedResult<Self> {
        let db = Database::create(path).map_err(|e| FedError::Storage(e.to_string()))?;
        let store = Self { db };
        store.ensure_tables()?;
        Ok(store)
    }

    /// Create an ACID in-memory `redb` database (exercises identical `redb` transaction logic).
    pub fn in_memory() -> FedResult<Self> {
        let db = Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let store = Self { db };
        store.ensure_tables()?;
        Ok(store)
    }

    fn ensure_tables(&self) -> FedResult<()> {
        let wtx = self
            .db
            .begin_write()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        {
            let _ = wtx
                .open_table(EPOCHS_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(FED_DEPOSITS_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(UNPAID_DEPOSIT_EXPIRY_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(MERKLE_TREES_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(MERKLE_TREE_META_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(SPENT_NULLIFIERS_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(PENDING_NULLIFIERS_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(MELTS_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(UNPAID_MELT_EXPIRY_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(SWAP_IDEMPOTENCY_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(SWAP_IDEMPOTENCY_EXPIRY_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(MELT_IDEMPOTENCY_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(RECOVERY_HINTS_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(VAULT_UTXOS_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(FED_META_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(BFT_LOG_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(BFT_LOCK_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(CREDITED_DEPOSIT_OUTPOINTS_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let _ = wtx
                .open_table(USED_GOV_CERTS_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            // One-time backfill of unpaid quote expiry secondary indexes for existing databases.
            let needs_expiry_backfill = {
                let meta = wtx
                    .open_table(FED_META_TABLE)
                    .map_err(|e| FedError::Storage(e.to_string()))?;
                let missing = meta
                    .get(META_KEY_UNPAID_EXPIRY_IDX_V1)
                    .map_err(|e| FedError::Storage(e.to_string()))?
                    .is_none();
                missing
            };
            if needs_expiry_backfill {
                let dep_entries: Vec<(u64, String)> = {
                    let tbl = wtx
                        .open_table(FED_DEPOSITS_TABLE)
                        .map_err(|e| FedError::Storage(e.to_string()))?;
                    let mut out = Vec::new();
                    for item in tbl.iter().map_err(|e| FedError::Storage(e.to_string()))? {
                        let (_, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
                        let q: StoredDepositQuote = serde_json::from_slice(val.value())
                            .map_err(|e| FedError::Storage(format!("decode deposit quote: {e}")))?;
                        if matches!(
                            q.state,
                            MintQuoteState::Unpaid | MintQuoteState::SeenMempool
                        ) {
                            out.push((q.expiry_unix, q.quote_id));
                        }
                    }
                    out
                };
                {
                    let mut idx = wtx
                        .open_table(UNPAID_DEPOSIT_EXPIRY_TABLE)
                        .map_err(|e| FedError::Storage(e.to_string()))?;
                    for (exp, qid) in &dep_entries {
                        idx.insert((*exp, qid.as_str()), ())
                            .map_err(|e| FedError::Storage(e.to_string()))?;
                    }
                }
                let melt_entries: Vec<(u64, String)> = {
                    let tbl = wtx
                        .open_table(MELTS_TABLE)
                        .map_err(|e| FedError::Storage(e.to_string()))?;
                    let mut out = Vec::new();
                    for item in tbl.iter().map_err(|e| FedError::Storage(e.to_string()))? {
                        let (_, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
                        let m: StoredMeltRecord = serde_json::from_slice(val.value())
                            .map_err(|e| FedError::Storage(format!("decode melt record: {e}")))?;
                        if m.state == MeltState::Unpaid {
                            out.push((m.expiry_unix, m.quote_id));
                        }
                    }
                    out
                };
                {
                    let mut idx = wtx
                        .open_table(UNPAID_MELT_EXPIRY_TABLE)
                        .map_err(|e| FedError::Storage(e.to_string()))?;
                    for (exp, qid) in &melt_entries {
                        idx.insert((*exp, qid.as_str()), ())
                            .map_err(|e| FedError::Storage(e.to_string()))?;
                    }
                }
                let mut meta = wtx
                    .open_table(FED_META_TABLE)
                    .map_err(|e| FedError::Storage(e.to_string()))?;
                meta.insert(META_KEY_UNPAID_EXPIRY_IDX_V1, b"1".as_slice())
                    .map_err(|e| FedError::Storage(e.to_string()))?;
            }
        }
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn begin_write(&self) -> FedResult<WriteTransaction> {
        self.db
            .begin_write()
            .map_err(|e| FedError::Storage(e.to_string()))
    }

    /// Compact the underlying `redb` database file in place to return freed pages to the OS.
    pub fn compact(&mut self) -> FedResult<bool> {
        self.db
            .compact()
            .map_err(|e| FedError::Storage(e.to_string()))
    }

    /// Count currently stored rows in `EPOCHS_TABLE`.
    pub fn epoch_count(&self) -> FedResult<usize> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(EPOCHS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(tbl.len().map_err(|e| FedError::Storage(e.to_string()))? as usize)
    }

    /// Count currently stored rows in `BFT_LOG_TABLE`.
    pub fn bft_log_count(&self) -> FedResult<usize> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(BFT_LOG_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(tbl.len().map_err(|e| FedError::Storage(e.to_string()))? as usize)
    }

    /// Count currently stored rows in `SWAP_IDEMPOTENCY_TABLE`.
    pub fn swap_idempotency_count(&self) -> FedResult<usize> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(SWAP_IDEMPOTENCY_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(tbl.len().map_err(|e| FedError::Storage(e.to_string()))? as usize)
    }

    // --- Federation metadata ---

    pub fn load_fed_state(&self) -> FedResult<Option<StoredFederationState>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(FED_META_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let Some(guard) = tbl
            .get(META_KEY_STATE)
            .map_err(|e| FedError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        let st = serde_json::from_slice(guard.value())
            .map_err(|e| FedError::Storage(format!("decode fed state: {e}")))?;
        Ok(Some(st))
    }

    pub fn write_fed_state(wtx: &WriteTransaction, state: &StoredFederationState) -> FedResult<()> {
        let bytes = serde_json::to_vec(state)
            .map_err(|e| FedError::Storage(format!("encode fed state: {e}")))?;
        let mut tbl = wtx
            .open_table(FED_META_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(META_KEY_STATE, bytes.as_slice())
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    // --- Epochs ---

    pub fn write_epoch(wtx: &WriteTransaction, epoch: &StoredEpochHeader) -> FedResult<()> {
        let bytes = serde_json::to_vec(epoch)
            .map_err(|e| FedError::Storage(format!("encode epoch: {e}")))?;
        let mut tbl = wtx
            .open_table(EPOCHS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(epoch.epoch_id, bytes.as_slice())
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_epoch(&self, epoch_id: u64) -> FedResult<Option<StoredEpochHeader>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(EPOCHS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let Some(guard) = tbl
            .get(epoch_id)
            .map_err(|e| FedError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        let hdr = serde_json::from_slice(guard.value())
            .map_err(|e| FedError::Storage(format!("decode epoch: {e}")))?;
        Ok(Some(hdr))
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
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(EPOCHS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        // Reverse-iterate from the highest epoch_id so the first match is immediately optimal.
        for item in tbl
            .iter()
            .map_err(|e| FedError::Storage(e.to_string()))?
            .rev()
        {
            let (_, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
            let hdr: StoredEpochHeader = serde_json::from_slice(val.value())
                .map_err(|e| FedError::Storage(format!("decode epoch: {e}")))?;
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
            let tree_tbl = wtx
                .open_table(MERKLE_TREE_META_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            for item in tree_tbl
                .iter()
                .map_err(|e| FedError::Storage(e.to_string()))?
            {
                let (k, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
                let meta: StoredTreeMeta = serde_json::from_slice(val.value())
                    .map_err(|e| FedError::Storage(format!("decode tree meta: {e}")))?;
                if meta.state != TreeState::Pruned {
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
            let tbl = wtx
                .open_table(EPOCHS_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let total_rows = tbl.len().map_err(|e| FedError::Storage(e.to_string()))?;
            if total_rows <= keep_tail.saturating_add(live_trees.len().max(1) as u64) {
                return Ok(0);
            }
            let mut scanned = 0usize;
            for item in tbl
                .iter()
                .map_err(|e| FedError::Storage(e.to_string()))?
                .rev()
            {
                let (k, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
                scanned = scanned.saturating_add(1);
                let eid = k.value();
                let hdr: StoredEpochHeader = serde_json::from_slice(val.value())
                    .map_err(|e| FedError::Storage(format!("decode epoch: {e}")))?;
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

        let mut tbl = wtx
            .open_table(EPOCHS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        for eid in &to_remove {
            tbl.remove(*eid)
                .map_err(|e| FedError::Storage(e.to_string()))?;
        }
        Ok(to_remove.len())
    }

    // --- Distributed BFT Log (`BFT_LOG_TABLE`) & Safety Lock (`BFT_LOCK_TABLE`) ---

    pub fn load_bft_replica_state(&self) -> FedResult<Option<BftReplicaState>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(BFT_LOCK_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let Some(guard) = tbl
            .get(BFT_LOCK_KEY)
            .map_err(|e| FedError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        let st = serde_json::from_slice(guard.value())
            .map_err(|e| FedError::Storage(format!("decode bft replica state: {e}")))?;
        Ok(Some(st))
    }

    pub fn load_bft_replica_state_in_wtx(
        wtx: &WriteTransaction,
    ) -> FedResult<Option<BftReplicaState>> {
        let tbl = wtx
            .open_table(BFT_LOCK_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let Some(guard) = tbl
            .get(BFT_LOCK_KEY)
            .map_err(|e| FedError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        let st = serde_json::from_slice(guard.value())
            .map_err(|e| FedError::Storage(format!("decode bft replica state: {e}")))?;
        Ok(Some(st))
    }

    pub fn write_bft_replica_state_in_wtx(
        wtx: &WriteTransaction,
        state: &BftReplicaState,
    ) -> FedResult<()> {
        let bytes = serde_json::to_vec(state)
            .map_err(|e| FedError::Storage(format!("encode bft replica state: {e}")))?;
        let mut tbl = wtx
            .open_table(BFT_LOCK_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(BFT_LOCK_KEY, bytes.as_slice())
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_bft_log_entry(&self, epoch_seq: u64) -> FedResult<Option<BftLogEntry>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(BFT_LOG_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let Some(guard) = tbl
            .get(epoch_seq)
            .map_err(|e| FedError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        let entry = serde_json::from_slice(guard.value())
            .map_err(|e| FedError::Storage(format!("decode bft log entry: {e}")))?;
        Ok(Some(entry))
    }

    pub fn load_bft_log_entry_in_wtx(
        wtx: &WriteTransaction,
        epoch_seq: u64,
    ) -> FedResult<Option<BftLogEntry>> {
        let tbl = wtx
            .open_table(BFT_LOG_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let Some(guard) = tbl
            .get(epoch_seq)
            .map_err(|e| FedError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        let entry = serde_json::from_slice(guard.value())
            .map_err(|e| FedError::Storage(format!("decode bft log entry: {e}")))?;
        Ok(Some(entry))
    }

    pub fn write_bft_log_entry_in_wtx(
        wtx: &WriteTransaction,
        entry: &BftLogEntry,
    ) -> FedResult<()> {
        let bytes = serde_json::to_vec(entry)
            .map_err(|e| FedError::Storage(format!("encode bft log entry: {e}")))?;
        let mut tbl = wtx
            .open_table(BFT_LOG_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(entry.epoch_seq, bytes.as_slice())
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Return the lowest `epoch_seq` currently retained in `BFT_LOG_TABLE` (`None` if empty).
    pub fn earliest_bft_log_seq(&self) -> FedResult<Option<u64>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(BFT_LOG_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        if let Some(item) = tbl
            .iter()
            .map_err(|e| FedError::Storage(e.to_string()))?
            .next()
        {
            let (k, _) = item.map_err(|e| FedError::Storage(e.to_string()))?;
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
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(BFT_LOG_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        let mut total_bytes = 2usize; // JSON array brackets `[]`
        for item in tbl
            .range(from_seq..=u64::MAX)
            .map_err(|e| FedError::Storage(e.to_string()))?
        {
            if out.len() >= max_entries {
                break;
            }
            let (key, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
            if out.is_empty() && from_seq >= 1 && key.value() != from_seq {
                // `from_seq` was pruned on this replica (first available entry is higher).
                // Return an empty page so lagging peers cleanly fall back to another peer.
                return Ok(Vec::new());
            }
            let entry_len = val.value().len().saturating_add(1); // comma separator
            if !out.is_empty() && total_bytes.saturating_add(entry_len) > max_bytes {
                break;
            }
            let entry: BftLogEntry = serde_json::from_slice(val.value())
                .map_err(|e| FedError::Storage(format!("decode bft log entry: {e}")))?;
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
            let rtx = self
                .db
                .begin_read()
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let tbl = rtx
                .open_table(BFT_LOG_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            for item in tbl
                .range(1u64..=max_prune_seq)
                .map_err(|e| FedError::Storage(e.to_string()))?
            {
                if to_delete.len() >= max_delete {
                    break;
                }
                let (k, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
                let entry: BftLogEntry = serde_json::from_slice(val.value())
                    .map_err(|e| FedError::Storage(format!("decode bft log entry: {e}")))?;
                if entry.proposal.epoch_timestamp > cutoff_ts {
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
            let mut tbl = wtx
                .open_table(BFT_LOG_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            for seq in &to_delete {
                tbl.remove(*seq)
                    .map_err(|e| FedError::Storage(e.to_string()))?;
            }
        }
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(to_delete.len())
    }

    // --- Merkle trees (sparse ACID depth-28 trees) ---

    pub fn load_tree_meta(&self, tree_id: u32) -> FedResult<Option<StoredTreeMeta>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(MERKLE_TREE_META_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let Some(guard) = tbl
            .get(tree_id)
            .map_err(|e| FedError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        let meta = serde_json::from_slice(guard.value())
            .map_err(|e| FedError::Storage(format!("decode tree meta: {e}")))?;
        Ok(Some(meta))
    }

    pub fn load_tree_meta_in_wtx(
        wtx: &WriteTransaction,
        tree_id: u32,
    ) -> FedResult<Option<StoredTreeMeta>> {
        let tbl = wtx
            .open_table(MERKLE_TREE_META_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let Some(guard) = tbl
            .get(tree_id)
            .map_err(|e| FedError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        let meta = serde_json::from_slice(guard.value())
            .map_err(|e| FedError::Storage(format!("decode tree meta: {e}")))?;
        Ok(Some(meta))
    }

    pub fn write_tree_meta(wtx: &WriteTransaction, meta: &StoredTreeMeta) -> FedResult<()> {
        let bytes = serde_json::to_vec(meta)
            .map_err(|e| FedError::Storage(format!("encode tree meta: {e}")))?;
        let mut tbl = wtx
            .open_table(MERKLE_TREE_META_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(meta.tree_id, bytes.as_slice())
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list_all_tree_metas(&self) -> FedResult<Vec<StoredTreeMeta>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(MERKLE_TREE_META_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for item in tbl.iter().map_err(|e| FedError::Storage(e.to_string()))? {
            let (_, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
            let meta: StoredTreeMeta = serde_json::from_slice(val.value())
                .map_err(|e| FedError::Storage(format!("decode tree meta: {e}")))?;
            out.push(meta);
        }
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
            let mut nodes = wtx
                .open_table(MERKLE_TREES_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            for cm in commitments {
                let leaf_index = meta.leaf_count;
                let mut current = merkle_leaf_hash(cm);
                let mut idx = leaf_index;
                nodes
                    .insert((tree_id, 0u8, idx), current)
                    .map_err(|e| FedError::Storage(e.to_string()))?;

                for level in 0..(TREE_DEPTH as u8) {
                    let sibling = match nodes
                        .get((tree_id, level, idx ^ 1))
                        .map_err(|e| FedError::Storage(e.to_string()))?
                    {
                        Some(v) => v.value(),
                        None => empties[level as usize],
                    };
                    let parent = if (idx & 1) == 0 {
                        merkle_node_hash(&current, &sibling)
                    } else {
                        merkle_node_hash(&sibling, &current)
                    };
                    idx >>= 1;
                    nodes
                        .insert((tree_id, level + 1, idx), parent)
                        .map_err(|e| FedError::Storage(e.to_string()))?;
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

    /// Compute the depth-28 authentication path for `(tree_id, leaf_index)` from `MERKLE_TREES_TABLE`.
    pub fn read_merkle_path(
        &self,
        tree_id: u32,
        leaf_index: u32,
    ) -> FedResult<(Vec<Hash32>, StoredTreeMeta)> {
        let meta = self
            .load_tree_meta(tree_id)?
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
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let nodes = rtx
            .open_table(MERKLE_TREES_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let empties = empty_roots();
        let mut siblings = Vec::with_capacity(TREE_DEPTH);
        let mut idx = leaf_index;
        for level in 0..(TREE_DEPTH as u8) {
            let sib = match nodes
                .get((tree_id, level, idx ^ 1))
                .map_err(|e| FedError::Storage(e.to_string()))?
            {
                Some(v) => v.value(),
                None => empties[level as usize],
            };
            siblings.push(sib);
            idx >>= 1;
        }
        Ok((siblings, meta))
    }

    /// Export a `2^bucket_height` leaf chunk (default `bucket_height = 10` -> 1,024 leaves) plus
    /// the `TREE_DEPTH - bucket_height` upper siblings for privacy-preserving subtree sync.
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
        let meta = self
            .load_tree_meta(tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("merkle tree {tree_id}")))?;
        if meta.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(tree_id));
        }
        let bucket_size = 1u32 << bucket_height;
        let start = bucket_index
            .checked_mul(bucket_size)
            .ok_or_else(|| FedError::InvalidRequest("bucket_index overflow".into()))?;
        if start >= MAX_TREE_LEAVES {
            return Err(FedError::InvalidRequest("bucket_index out of range".into()));
        }

        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let nodes = rtx
            .open_table(MERKLE_TREES_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let empties = empty_roots();

        let mut leaves = Vec::with_capacity(bucket_size as usize);
        for offset in 0..bucket_size {
            let h = match nodes
                .get((tree_id, 0u8, start + offset))
                .map_err(|e| FedError::Storage(e.to_string()))?
            {
                Some(v) => v.value(),
                None => empties[0],
            };
            leaves.push(h);
        }

        let mut upper_siblings = Vec::with_capacity(TREE_DEPTH - bucket_height as usize);
        let mut idx = bucket_index;
        for level in bucket_height..(TREE_DEPTH as u8) {
            let sib = match nodes
                .get((tree_id, level, idx ^ 1))
                .map_err(|e| FedError::Storage(e.to_string()))?
            {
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
            let mut tbl = wtx
                .open_table(MERKLE_TREES_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let keys: Vec<(u32, u8, u32)> = tbl
                .range((tree_id, 0u8, 0u32)..=(tree_id, u8::MAX, u32::MAX))
                .map_err(|e| FedError::Storage(e.to_string()))?
                .map(|res| res.map(|(k, _)| k.value()))
                .collect::<Result<_, _>>()
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let count = keys.len();
            for k in keys {
                tbl.remove(k)
                    .map_err(|e| FedError::Storage(e.to_string()))?;
            }
            count
        };

        // 2. Hash & prune SPENT_NULLIFIERS_TABLE partition for tree_id.
        let (pruned_nfs, nf_digest) = {
            let mut tbl = wtx
                .open_table(SPENT_NULLIFIERS_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"scruple-ecash-prune-nf-v1");
            hasher.update(&tree_id.to_le_bytes());
            let mut keys: Vec<Vec<u8>> = Vec::new();
            {
                let range = tbl
                    .range((tree_id, &[][..])..=(tree_id, &[0xffu8; 32][..]))
                    .map_err(|e| FedError::Storage(e.to_string()))?;
                for item in range {
                    let (k, _) = item.map_err(|e| FedError::Storage(e.to_string()))?;
                    let (_, nf) = k.value();
                    hasher.update(nf);
                    keys.push(nf.to_vec());
                }
            }
            let count = keys.len();
            for nf in &keys {
                tbl.remove((tree_id, nf.as_slice()))
                    .map_err(|e| FedError::Storage(e.to_string()))?;
            }
            (count, *hasher.finalize().as_bytes())
        };

        // 3. Prune RECOVERY_HINTS_TABLE partition for tree_id.
        let pruned_hints = {
            let mut tbl = wtx
                .open_table(RECOVERY_HINTS_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let mut keys: Vec<Vec<u8>> = Vec::new();
            {
                let range = tbl
                    .range((tree_id, &[][..])..=(tree_id, &[0xffu8; 16][..]))
                    .map_err(|e| FedError::Storage(e.to_string()))?;
                for item in range {
                    let (k, _) = item.map_err(|e| FedError::Storage(e.to_string()))?;
                    let (_, tag) = k.value();
                    keys.push(tag.to_vec());
                }
            }
            let count = keys.len();
            for tag in &keys {
                tbl.remove((tree_id, tag.as_slice()))
                    .map_err(|e| FedError::Storage(e.to_string()))?;
            }
            count
        };

        Ok((pruned_nodes, pruned_nfs, pruned_hints, nf_digest))
    }

    // --- Nullifiers (partitioned by `tree_id`) ---

    pub fn check_nullifier_states(
        &self,
        tree_id: u32,
        nullifiers: &[Hash32],
    ) -> FedResult<Vec<NullifierState>> {
        let meta = self
            .load_tree_meta(tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("merkle tree {tree_id}")))?;
        if meta.state == TreeState::Pruned {
            return Ok(vec![NullifierState::Pruned; nullifiers.len()]);
        }
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let spent = rtx
            .open_table(SPENT_NULLIFIERS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let pending = rtx
            .open_table(PENDING_NULLIFIERS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let mut states = Vec::with_capacity(nullifiers.len());
        for nf in nullifiers {
            if spent
                .get((tree_id, nf.as_slice()))
                .map_err(|e| FedError::Storage(e.to_string()))?
                .is_some()
            {
                states.push(NullifierState::Spent);
            } else if pending
                .get((tree_id, nf.as_slice()))
                .map_err(|e| FedError::Storage(e.to_string()))?
                .is_some()
            {
                states.push(NullifierState::Pending);
            } else {
                states.push(NullifierState::Unspent);
            }
        }
        Ok(states)
    }

    pub fn ensure_nullifiers_unspent_in_wtx(
        wtx: &WriteTransaction,
        tree_id: u32,
        nullifiers: &[Hash32],
    ) -> FedResult<()> {
        // C6 defense-in-depth: never treat nullifiers as unspent on a PRUNED sunset tree whose
        // SPENT_NULLIFIERS_TABLE partition was already wiped!
        let meta = Self::load_tree_meta_in_wtx(wtx, tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("merkle tree {tree_id}")))?;
        if meta.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(tree_id));
        }
        let spent = wtx
            .open_table(SPENT_NULLIFIERS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let pending = wtx
            .open_table(PENDING_NULLIFIERS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        for nf in nullifiers {
            if spent
                .get((tree_id, nf.as_slice()))
                .map_err(|e| FedError::Storage(e.to_string()))?
                .is_some()
            {
                return Err(FedError::NullifierAlreadySpent);
            }
            if pending
                .get((tree_id, nf.as_slice()))
                .map_err(|e| FedError::Storage(e.to_string()))?
                .is_some()
            {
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
        let mut spent = wtx
            .open_table(SPENT_NULLIFIERS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        for nf in nullifiers {
            spent
                .insert((tree_id, nf.as_slice()), epoch_id)
                .map_err(|e| FedError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    pub fn lock_nullifiers_pending_in_wtx(
        wtx: &WriteTransaction,
        tree_id: u32,
        nullifiers: &[Hash32],
        melt_quote_id: &str,
    ) -> FedResult<()> {
        let mut pending = wtx
            .open_table(PENDING_NULLIFIERS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        for nf in nullifiers {
            pending
                .insert((tree_id, nf.as_slice()), melt_quote_id)
                .map_err(|e| FedError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    pub fn unlock_pending_nullifiers_in_wtx(
        wtx: &WriteTransaction,
        tree_id: u32,
        nullifiers: &[Hash32],
    ) -> FedResult<()> {
        let mut pending = wtx
            .open_table(PENDING_NULLIFIERS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        for nf in nullifiers {
            pending
                .remove((tree_id, nf.as_slice()))
                .map_err(|e| FedError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    pub fn all_nullifiers_pending_for_quote(
        &self,
        tree_id: u32,
        nullifiers: &[Hash32],
        quote_id: &str,
    ) -> FedResult<bool> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let pending = rtx
            .open_table(PENDING_NULLIFIERS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        for nf in nullifiers {
            let Some(val) = pending
                .get((tree_id, nf.as_slice()))
                .map_err(|e| FedError::Storage(e.to_string()))?
            else {
                return Ok(false);
            };
            if val.value() != quote_id {
                return Ok(false);
            }
        }
        Ok(!nullifiers.is_empty())
    }

    pub fn has_pending_nullifiers_for_tree(&self, tree_id: u32) -> FedResult<bool> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let pending = rtx
            .open_table(PENDING_NULLIFIERS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let mut iter = pending
            .range((tree_id, &[][..])..=(tree_id, &[0xffu8; 32][..]))
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(iter.next().is_some())
    }

    // --- Deposits (`FED_DEPOSITS_TABLE`) ---

    pub fn write_deposit_in_wtx(
        wtx: &WriteTransaction,
        quote: &StoredDepositQuote,
    ) -> FedResult<()> {
        let bytes = serde_json::to_vec(quote)
            .map_err(|e| FedError::Storage(format!("encode deposit quote: {e}")))?;
        {
            let mut tbl = wtx
                .open_table(FED_DEPOSITS_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            tbl.insert(quote.quote_id.as_str(), bytes.as_slice())
                .map_err(|e| FedError::Storage(e.to_string()))?;
        }
        let mut idx = wtx
            .open_table(UNPAID_DEPOSIT_EXPIRY_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        if matches!(
            quote.state,
            MintQuoteState::Unpaid | MintQuoteState::SeenMempool
        ) {
            idx.insert((quote.expiry_unix, quote.quote_id.as_str()), ())
                .map_err(|e| FedError::Storage(e.to_string()))?;
        } else {
            idx.remove((quote.expiry_unix, quote.quote_id.as_str()))
                .map_err(|e| FedError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    pub fn load_deposit_in_wtx(
        wtx: &WriteTransaction,
        quote_id: &str,
    ) -> FedResult<Option<StoredDepositQuote>> {
        let tbl = wtx
            .open_table(FED_DEPOSITS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let Some(guard) = tbl
            .get(quote_id)
            .map_err(|e| FedError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        let q = serde_json::from_slice(guard.value())
            .map_err(|e| FedError::Storage(format!("decode deposit quote: {e}")))?;
        Ok(Some(q))
    }

    /// Deterministically transition all `Unpaid | SeenMempool` deposit quotes with
    /// `now_unix > expiry_unix` to `Expired` inside `wtx` (leaving `monitor_until_unix` intact).
    /// Uses `UNPAID_DEPOSIT_EXPIRY_TABLE` so cost is `O(expired)` rather than scanning all history.
    pub fn expire_unpaid_deposits_in_wtx(
        wtx: &WriteTransaction,
        now_unix: u64,
    ) -> FedResult<usize> {
        if now_unix == 0 {
            return Ok(0);
        }
        let expired_keys: Vec<(u64, String)> = {
            let idx = wtx
                .open_table(UNPAID_DEPOSIT_EXPIRY_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let mut out = Vec::new();
            for item in idx
                .range(..(now_unix, ""))
                .map_err(|e| FedError::Storage(e.to_string()))?
            {
                let (k, _) = item.map_err(|e| FedError::Storage(e.to_string()))?;
                let (exp, qid) = k.value();
                out.push((exp, qid.to_string()));
            }
            out
        };
        let mut count = 0usize;
        for (exp, qid) in expired_keys {
            if let Some(mut q) = Self::load_deposit_in_wtx(wtx, &qid)? {
                if matches!(
                    q.state,
                    MintQuoteState::Unpaid | MintQuoteState::SeenMempool
                ) && now_unix > q.expiry_unix
                {
                    q.state = MintQuoteState::Expired;
                    Self::write_deposit_in_wtx(wtx, &q)?;
                    count += 1;
                    continue;
                }
            }
            // Remove any stale index entry whose primary record is already non-unpaid or absent.
            let mut idx = wtx
                .open_table(UNPAID_DEPOSIT_EXPIRY_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            idx.remove((exp, qid.as_str()))
                .map_err(|e| FedError::Storage(e.to_string()))?;
        }
        Ok(count)
    }

    pub fn load_deposit(&self, quote_id: &str) -> FedResult<Option<StoredDepositQuote>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(FED_DEPOSITS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let Some(guard) = tbl
            .get(quote_id)
            .map_err(|e| FedError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        let q = serde_json::from_slice(guard.value())
            .map_err(|e| FedError::Storage(format!("decode deposit quote: {e}")))?;
        Ok(Some(q))
    }

    pub fn list_all_deposits(&self) -> FedResult<Vec<StoredDepositQuote>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(FED_DEPOSITS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for item in tbl.iter().map_err(|e| FedError::Storage(e.to_string()))? {
            let (_, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
            let q: StoredDepositQuote = serde_json::from_slice(val.value())
                .map_err(|e| FedError::Storage(format!("decode deposit quote: {e}")))?;
            out.push(q);
        }
        Ok(out)
    }

    /// Returns `true` if any persisted deposit quote in `FED_DEPOSITS_TABLE` already uses `addr_hash` (C2).
    pub fn has_deposit_with_addr_hash(&self, addr_hash: &Hash32) -> FedResult<bool> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(FED_DEPOSITS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        for item in tbl.iter().map_err(|e| FedError::Storage(e.to_string()))? {
            let (_, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
            let q: StoredDepositQuote = serde_json::from_slice(val.value())
                .map_err(|e| FedError::Storage(format!("decode deposit quote: {e}")))?;
            if &q.addr_hash == addr_hash {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Collect all `addr_hash`es currently assigned to deposit quotes in `FED_DEPOSITS_TABLE`
    /// in a single linear scan (avoids O(UTXOs × deposits) nested scans under engine lock).
    pub fn deposit_addr_hashes(&self) -> FedResult<BTreeSet<Hash32>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(FED_DEPOSITS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let mut out = BTreeSet::new();
        for item in tbl.iter().map_err(|e| FedError::Storage(e.to_string()))? {
            let (_, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
            let q: StoredDepositQuote = serde_json::from_slice(val.value())
                .map_err(|e| FedError::Storage(format!("decode deposit quote: {e}")))?;
            out.insert(q.addr_hash);
        }
        Ok(out)
    }

    /// Count currently active (unpaid & unexpired) mint quotes (H1 HD-pool exhaustion cap).
    /// Counts both `Unpaid` and `SeenMempool` (pre-confirmation) via `UNPAID_DEPOSIT_EXPIRY_TABLE`
    /// in `O(active)` without decoding historical quotes.
    pub fn count_active_unpaid_deposits(&self, now_unix: u64) -> FedResult<usize> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let idx = rtx
            .open_table(UNPAID_DEPOSIT_EXPIRY_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let mut count = 0usize;
        for item in idx
            .range((now_unix, "")..)
            .map_err(|e| FedError::Storage(e.to_string()))?
        {
            let _ = item.map_err(|e| FedError::Storage(e.to_string()))?;
            count += 1;
        }
        Ok(count)
    }

    pub fn count_active_unpaid_melts(&self, now_unix: u64) -> FedResult<usize> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let idx = rtx
            .open_table(UNPAID_MELT_EXPIRY_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let mut count = 0usize;
        for item in idx
            .range((now_unix, "")..)
            .map_err(|e| FedError::Storage(e.to_string()))?
        {
            let _ = item.map_err(|e| FedError::Storage(e.to_string()))?;
            count += 1;
        }
        Ok(count)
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
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(CREDITED_DEPOSIT_OUTPOINTS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let key = Self::deposit_outpoint_key(txid, out_index);
        let guard = tbl
            .get(key.as_slice())
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(guard.map(|g| g.value().to_string()))
    }

    /// Check whether a `GovernanceCert` digest has already been committed (#9 replay protection).
    pub fn is_gov_cert_used(&self, cert_digest: &Hash32) -> FedResult<bool> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(USED_GOV_CERTS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(tbl
            .get(cert_digest)
            .map_err(|e| FedError::Storage(e.to_string()))?
            .is_some())
    }

    /// Atomically record `cert_digest -> committed_epoch_seq` in `USED_GOV_CERTS_TABLE`,
    /// rejecting any replay of a previously committed governance certificate (#9).
    pub fn mark_gov_cert_used_in_wtx(
        wtx: &WriteTransaction,
        cert_digest: &Hash32,
        committed_epoch_seq: u64,
    ) -> FedResult<()> {
        let mut tbl = wtx
            .open_table(USED_GOV_CERTS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        if tbl
            .get(cert_digest)
            .map_err(|e| FedError::Storage(e.to_string()))?
            .is_some()
        {
            return Err(FedError::InvalidRequest(
                "governance certificate already used".into(),
            ));
        }
        tbl.insert(cert_digest, committed_epoch_seq)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Atomically record credited L1 outpoints `(txid, out_index) -> quote_id` in
    /// `CREDITED_DEPOSIT_OUTPOINTS_TABLE`, rejecting any duplicate credit attempt (C2).
    pub fn mark_deposit_outpoints_credited_in_wtx(
        wtx: &WriteTransaction,
        outpoints: &[(Hash32, u32)],
        quote_id: &str,
    ) -> FedResult<()> {
        let mut tbl = wtx
            .open_table(CREDITED_DEPOSIT_OUTPOINTS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        for &(txid, out_index) in outpoints {
            let key = Self::deposit_outpoint_key(&txid, out_index);
            if let Some(existing) = tbl
                .get(key.as_slice())
                .map_err(|e| FedError::Storage(e.to_string()))?
            {
                if existing.value() != quote_id {
                    return Err(FedError::Conflict(format!(
                        "L1 deposit outpoint {}:{} already credited to quote {}",
                        hex::encode(txid),
                        out_index,
                        existing.value()
                    )));
                }
            }
            tbl.insert(key.as_slice(), quote_id)
                .map_err(|e| FedError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    // --- Melts (`MELTS_TABLE`) ---

    pub fn write_melt_in_wtx(wtx: &WriteTransaction, melt: &StoredMeltRecord) -> FedResult<()> {
        let bytes = serde_json::to_vec(melt)
            .map_err(|e| FedError::Storage(format!("encode melt record: {e}")))?;
        {
            let mut tbl = wtx
                .open_table(MELTS_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            tbl.insert(melt.quote_id.as_str(), bytes.as_slice())
                .map_err(|e| FedError::Storage(e.to_string()))?;
        }
        let mut idx = wtx
            .open_table(UNPAID_MELT_EXPIRY_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        if melt.state == MeltState::Unpaid {
            idx.insert((melt.expiry_unix, melt.quote_id.as_str()), ())
                .map_err(|e| FedError::Storage(e.to_string()))?;
        } else {
            idx.remove((melt.expiry_unix, melt.quote_id.as_str()))
                .map_err(|e| FedError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    pub fn load_melt_in_wtx(
        wtx: &WriteTransaction,
        quote_id: &str,
    ) -> FedResult<Option<StoredMeltRecord>> {
        let tbl = wtx
            .open_table(MELTS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let Some(guard) = tbl
            .get(quote_id)
            .map_err(|e| FedError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        let m = serde_json::from_slice(guard.value())
            .map_err(|e| FedError::Storage(format!("decode melt record: {e}")))?;
        Ok(Some(m))
    }

    /// Deterministically transition all `Unpaid` melt quotes with `now_unix > expiry_unix` to
    /// `Expired` inside `wtx`.
    /// Uses `UNPAID_MELT_EXPIRY_TABLE` so cost is `O(expired)` rather than scanning all history.
    pub fn expire_unpaid_melts_in_wtx(wtx: &WriteTransaction, now_unix: u64) -> FedResult<usize> {
        if now_unix == 0 {
            return Ok(0);
        }
        let expired_keys: Vec<(u64, String)> = {
            let idx = wtx
                .open_table(UNPAID_MELT_EXPIRY_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let mut out = Vec::new();
            for item in idx
                .range(..(now_unix, ""))
                .map_err(|e| FedError::Storage(e.to_string()))?
            {
                let (k, _) = item.map_err(|e| FedError::Storage(e.to_string()))?;
                let (exp, qid) = k.value();
                out.push((exp, qid.to_string()));
            }
            out
        };
        let mut count = 0usize;
        for (exp, qid) in expired_keys {
            if let Some(mut m) = Self::load_melt_in_wtx(wtx, &qid)? {
                if m.state == MeltState::Unpaid && now_unix > m.expiry_unix {
                    m.state = MeltState::Expired;
                    Self::write_melt_in_wtx(wtx, &m)?;
                    count += 1;
                    continue;
                }
            }
            let mut idx = wtx
                .open_table(UNPAID_MELT_EXPIRY_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            idx.remove((exp, qid.as_str()))
                .map_err(|e| FedError::Storage(e.to_string()))?;
        }
        Ok(count)
    }

    pub fn load_melt(&self, quote_id: &str) -> FedResult<Option<StoredMeltRecord>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(MELTS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let Some(guard) = tbl
            .get(quote_id)
            .map_err(|e| FedError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        let m = serde_json::from_slice(guard.value())
            .map_err(|e| FedError::Storage(format!("decode melt record: {e}")))?;
        Ok(Some(m))
    }

    pub fn list_all_melts(&self) -> FedResult<Vec<StoredMeltRecord>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(MELTS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for item in tbl.iter().map_err(|e| FedError::Storage(e.to_string()))? {
            let (_, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
            let m: StoredMeltRecord = serde_json::from_slice(val.value())
                .map_err(|e| FedError::Storage(format!("decode melt record: {e}")))?;
            out.push(m);
        }
        Ok(out)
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
        serde_json::to_vec(&compact)
            .map_err(|e| FedError::Storage(format!("encode swap idempotency: {e}")))
    }

    fn decode_swap_idempotency(bytes: &[u8]) -> FedResult<StoredSwapIdempotency> {
        let compact: CompactStoredSwapIdempotency = serde_json::from_slice(bytes)
            .map_err(|e| FedError::Storage(format!("decode swap idempotency: {e}")))?;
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
    ) -> FedResult<Option<T>>
    where
        Tbl: ReadableTable<&'static str, &'static [u8]>,
        F: Fn(&[u8]) -> FedResult<T>,
    {
        if let Some(guard) = tbl
            .get(Self::swap_req_key(request_id).as_str())
            .map_err(|e| FedError::Storage(e.to_string()))?
        {
            return Ok(Some(decode(guard.value())?));
        }
        if let Some(guard) = tbl
            .get(Self::swap_nf_key(in_tree_id, nf0).as_str())
            .map_err(|e| FedError::Storage(e.to_string()))?
        {
            if let Some(target_req_id) = Self::decode_idempotency_ptr(guard.value()) {
                let target_key = Self::swap_req_key(target_req_id);
                if let Some(target_guard) = tbl
                    .get(target_key.as_str())
                    .map_err(|e| FedError::Storage(e.to_string()))?
                {
                    return Ok(Some(decode(target_guard.value())?));
                }
                return Ok(None);
            }
            return Ok(Some(decode(guard.value())?));
        }
        Ok(None)
    }

    pub fn load_swap_idempotency_in_wtx(
        wtx: &WriteTransaction,
        request_id: &str,
        in_tree_id: u32,
        nf0: &Hash32,
    ) -> FedResult<Option<StoredSwapIdempotency>> {
        let tbl = wtx
            .open_table(SWAP_IDEMPOTENCY_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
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
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(SWAP_IDEMPOTENCY_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Self::resolve_idempotency_entry(
            &tbl,
            request_id,
            in_tree_id,
            nf0,
            Self::decode_swap_idempotency,
        )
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
            let mut tbl = wtx
                .open_table(SWAP_IDEMPOTENCY_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            tbl.insert(Self::swap_req_key(request_id).as_str(), bytes.as_slice())
                .map_err(|e| FedError::Storage(e.to_string()))?;
            // Store only a compact `ptr:<request_id>` under the secondary nullifier key instead
            // of duplicating the full SwapResponse + ML-DSA-65 signatures twice on disk.
            tbl.insert(Self::swap_nf_key(in_tree_id, nf0).as_str(), ptr.as_slice())
                .map_err(|e| FedError::Storage(e.to_string()))?;
        }
        {
            let mut exp_val = [0u8; 36];
            exp_val[..4].copy_from_slice(&in_tree_id.to_le_bytes());
            exp_val[4..].copy_from_slice(nf0);
            let mut exp_tbl = wtx
                .open_table(SWAP_IDEMPOTENCY_EXPIRY_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            exp_tbl
                .insert((entry.response.epoch_timestamp, request_id), &exp_val[..])
                .map_err(|e| FedError::Storage(e.to_string()))?;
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
            let rtx = self
                .db
                .begin_read()
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let exp_tbl = rtx
                .open_table(SWAP_IDEMPOTENCY_EXPIRY_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            for item in exp_tbl
                .range((0u64, "")..=(cutoff_ts, "\u{10ffff}"))
                .map_err(|e| FedError::Storage(e.to_string()))?
            {
                if expired.len() >= max_delete {
                    break;
                }
                let (k, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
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
            let mut tbl = wtx
                .open_table(SWAP_IDEMPOTENCY_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            let mut exp_tbl = wtx
                .open_table(SWAP_IDEMPOTENCY_EXPIRY_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            for (ts, req_id, in_tree_id, nf0) in &expired {
                tbl.remove(Self::swap_req_key(req_id).as_str())
                    .map_err(|e| FedError::Storage(e.to_string()))?;
                let nf_key = Self::swap_nf_key(*in_tree_id, nf0);
                let remove_nf = tbl
                    .get(nf_key.as_str())
                    .map_err(|e| FedError::Storage(e.to_string()))?
                    .map(|g| {
                        Self::decode_idempotency_ptr(g.value())
                            .map(|ptr_id| ptr_id == req_id.as_str())
                            .unwrap_or(true)
                    })
                    .unwrap_or(false);
                if remove_nf {
                    tbl.remove(nf_key.as_str())
                        .map_err(|e| FedError::Storage(e.to_string()))?;
                }
                exp_tbl
                    .remove((*ts, req_id.as_str()))
                    .map_err(|e| FedError::Storage(e.to_string()))?;
            }
        }
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(expired.len())
    }

    pub fn load_melt_idempotency(
        &self,
        request_id: &str,
        in_tree_id: u32,
        nf0: &Hash32,
    ) -> FedResult<Option<StoredMeltIdempotency>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(MELT_IDEMPOTENCY_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Self::resolve_idempotency_entry(&tbl, request_id, in_tree_id, nf0, |bytes| {
            serde_json::from_slice(bytes)
                .map_err(|e| FedError::Storage(format!("decode melt idempotency: {e}")))
        })
    }

    pub fn write_melt_idempotency_in_wtx(
        wtx: &WriteTransaction,
        request_id: &str,
        in_tree_id: u32,
        nf0: &Hash32,
        entry: &StoredMeltIdempotency,
    ) -> FedResult<()> {
        let bytes = serde_json::to_vec(entry)
            .map_err(|e| FedError::Storage(format!("encode melt idempotency: {e}")))?;
        let ptr = Self::encode_idempotency_ptr(request_id);
        let mut tbl = wtx
            .open_table(MELT_IDEMPOTENCY_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(Self::swap_req_key(request_id).as_str(), bytes.as_slice())
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(Self::swap_nf_key(in_tree_id, nf0).as_str(), ptr.as_slice())
            .map_err(|e| FedError::Storage(e.to_string()))?;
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
        let mut tbl = wtx
            .open_table(MELT_IDEMPOTENCY_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.remove(Self::swap_nf_key(in_tree_id, nf0).as_str())
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Returns `true` if any in-flight melt (`Pending | AwaitingRefill | Broadcast`) targets
    /// `tree_id` for its held change/refund commitments, preventing premature tree retirement.
    pub fn has_inflight_melts_targeting_tree_in_wtx(
        wtx: &WriteTransaction,
        tree_id: u32,
    ) -> FedResult<bool> {
        let tbl = wtx
            .open_table(MELTS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        for item in tbl.iter().map_err(|e| FedError::Storage(e.to_string()))? {
            let (_, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
            let m: StoredMeltRecord = serde_json::from_slice(val.value())
                .map_err(|e| FedError::Storage(format!("decode melt record: {e}")))?;
            if matches!(
                m.state,
                MeltState::Pending | MeltState::AwaitingRefill | MeltState::Broadcast
            ) && m.out_tree_id == Some(tree_id)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    // --- Recovery Hints (`RECOVERY_HINTS_TABLE`) ---

    pub fn write_recovery_hints_in_wtx(
        wtx: &WriteTransaction,
        tree_id: u32,
        entries: &[(u32, RecoveryHintEnvelope)],
    ) -> FedResult<()> {
        let mut tbl = wtx
            .open_table(RECOVERY_HINTS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        for (leaf_index, hint) in entries {
            let rec = StoredRecoveryHint {
                leaf_index: *leaf_index,
                ciphertext: hint.ciphertext.clone(),
            };
            let bytes = serde_json::to_vec(&rec)
                .map_err(|e| FedError::Storage(format!("encode recovery hint: {e}")))?;
            tbl.insert((tree_id, hint.tag.as_slice()), bytes.as_slice())
                .map_err(|e| FedError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    pub fn lookup_recovery_hints(&self, hint_tags: &[HintTag]) -> FedResult<Vec<RestoreHintEntry>> {
        let trees = self.list_all_tree_metas()?;
        let live_tree_ids: Vec<u32> = trees
            .into_iter()
            .filter(|m| m.state != TreeState::Pruned)
            .map(|m| m.tree_id)
            .collect();
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(RECOVERY_HINTS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for tag in hint_tags {
            for &tree_id in &live_tree_ids {
                if let Some(guard) = tbl
                    .get((tree_id, tag.as_slice()))
                    .map_err(|e| FedError::Storage(e.to_string()))?
                {
                    let rec: StoredRecoveryHint = serde_json::from_slice(guard.value())
                        .map_err(|e| FedError::Storage(format!("decode recovery hint: {e}")))?;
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
        let bytes = serde_json::to_vec(signer)
            .map_err(|e| FedError::Storage(format!("encode hot signer: {e}")))?;
        let mut tbl = wtx
            .open_table(VAULT_UTXOS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(VAULT_KEY_HOT_SIGNER, bytes.as_slice())
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_hot_signer(&self) -> FedResult<Option<IsolatedHotSigner>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(VAULT_UTXOS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let Some(guard) = tbl
            .get(VAULT_KEY_HOT_SIGNER)
            .map_err(|e| FedError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        let signer = serde_json::from_slice(guard.value())
            .map_err(|e| FedError::Storage(format!("decode hot signer: {e}")))?;
        Ok(Some(signer))
    }

    pub fn write_vault_utxo_in_wtx(wtx: &WriteTransaction, rec: &VaultUtxoRecord) -> FedResult<()> {
        let bytes = serde_json::to_vec(rec)
            .map_err(|e| FedError::Storage(format!("encode vault utxo: {e}")))?;
        let mut tbl = wtx
            .open_table(VAULT_UTXOS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(Self::utxo_key(&rec.outpoint).as_str(), bytes.as_slice())
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn remove_vault_utxo_in_wtx(wtx: &WriteTransaction, op: &OutPoint) -> FedResult<()> {
        let mut tbl = wtx
            .open_table(VAULT_UTXOS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.remove(Self::utxo_key(op).as_str())
            .map_err(|e| FedError::Storage(e.to_string()))?;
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
            let tbl = wtx
                .open_table(VAULT_UTXOS_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            for item in tbl
                .range("utxo:".."utxo;")
                .map_err(|e| FedError::Storage(e.to_string()))?
            {
                let (k, v) = item.map_err(|e| FedError::Storage(e.to_string()))?;
                let mut rec: VaultUtxoRecord = serde_json::from_slice(v.value())
                    .map_err(|e| FedError::Storage(format!("decode vault utxo: {e}")))?;
                if rec.reserved_by_batch.as_deref() == Some(batch_id) {
                    rec.reserved_by_batch = None;
                    let bytes = serde_json::to_vec(&rec)
                        .map_err(|e| FedError::Storage(format!("encode vault utxo: {e}")))?;
                    to_update.push((k.value().to_string(), bytes));
                }
            }
        }
        if !to_update.is_empty() {
            let mut tbl = wtx
                .open_table(VAULT_UTXOS_TABLE)
                .map_err(|e| FedError::Storage(e.to_string()))?;
            for (k, bytes) in to_update {
                tbl.insert(k.as_str(), bytes.as_slice())
                    .map_err(|e| FedError::Storage(e.to_string()))?;
            }
        }
        Ok(())
    }

    pub fn list_vault_utxos(&self) -> FedResult<Vec<VaultUtxoRecord>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(VAULT_UTXOS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for item in tbl
            .range("utxo:".."utxo;")
            .map_err(|e| FedError::Storage(e.to_string()))?
        {
            let (_k, v) = item.map_err(|e| FedError::Storage(e.to_string()))?;
            let rec: VaultUtxoRecord = serde_json::from_slice(v.value())
                .map_err(|e| FedError::Storage(format!("decode vault utxo: {e}")))?;
            out.push(rec);
        }
        out.sort_by_key(|u| u.outpoint);
        Ok(out)
    }

    pub fn write_melt_batch_in_wtx(
        wtx: &WriteTransaction,
        batch: &StoredMeltBatch,
    ) -> FedResult<()> {
        let bytes = serde_json::to_vec(batch)
            .map_err(|e| FedError::Storage(format!("encode melt batch: {e}")))?;
        let mut tbl = wtx
            .open_table(VAULT_UTXOS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(Self::batch_key(&batch.batch_id).as_str(), bytes.as_slice())
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    fn transfer_key(transfer_id: &str) -> String {
        format!("transfer:{transfer_id}")
    }

    pub fn write_vault_transfer_in_wtx(
        wtx: &WriteTransaction,
        transfer: &StoredVaultTransfer,
    ) -> FedResult<()> {
        let bytes = serde_json::to_vec(transfer)
            .map_err(|e| FedError::Storage(format!("encode vault transfer: {e}")))?;
        let mut tbl = wtx
            .open_table(VAULT_UTXOS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(
            Self::transfer_key(&transfer.transfer_id).as_str(),
            bytes.as_slice(),
        )
        .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list_vault_transfers(&self) -> FedResult<Vec<StoredVaultTransfer>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(VAULT_UTXOS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for item in tbl
            .range("transfer:".."transfer;")
            .map_err(|e| FedError::Storage(e.to_string()))?
        {
            let (_k, v) = item.map_err(|e| FedError::Storage(e.to_string()))?;
            let t: StoredVaultTransfer = serde_json::from_slice(v.value())
                .map_err(|e| FedError::Storage(format!("decode vault transfer: {e}")))?;
            out.push(t);
        }
        out.sort_by(|a, b| a.transfer_id.cmp(&b.transfer_id));
        Ok(out)
    }

    pub fn load_melt_batch_in_wtx(
        wtx: &WriteTransaction,
        batch_id: &str,
    ) -> FedResult<Option<StoredMeltBatch>> {
        let tbl = wtx
            .open_table(VAULT_UTXOS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let Some(guard) = tbl
            .get(Self::batch_key(batch_id).as_str())
            .map_err(|e| FedError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        let batch = serde_json::from_slice(guard.value())
            .map_err(|e| FedError::Storage(format!("decode melt batch: {e}")))?;
        Ok(Some(batch))
    }

    pub fn load_melt_batch(&self, batch_id: &str) -> FedResult<Option<StoredMeltBatch>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(VAULT_UTXOS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let Some(guard) = tbl
            .get(Self::batch_key(batch_id).as_str())
            .map_err(|e| FedError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        let batch = serde_json::from_slice(guard.value())
            .map_err(|e| FedError::Storage(format!("decode melt batch: {e}")))?;
        Ok(Some(batch))
    }

    pub fn list_melt_batches(&self) -> FedResult<Vec<StoredMeltBatch>> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(VAULT_UTXOS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for item in tbl
            .range("batch:".."batch;")
            .map_err(|e| FedError::Storage(e.to_string()))?
        {
            let (_k, v) = item.map_err(|e| FedError::Storage(e.to_string()))?;
            let b: StoredMeltBatch = serde_json::from_slice(v.value())
                .map_err(|e| FedError::Storage(format!("decode melt batch: {e}")))?;
            out.push(b);
        }
        out.sort_by(|a, b| a.batch_id.cmp(&b.batch_id));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple_cash_core::{verify_merkle_path, IncrementalMerkleTree};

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
