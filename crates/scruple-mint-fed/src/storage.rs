//! 100% ACID persistence layer backed by pure-Rust `redb` per SIP-0002 v1.1 §5.3.
//!
//! All state transitions execute inside a single `redb::WriteTransaction`, guaranteeing
//! crash-atomic updates across Merkle tree nodes, nullifier partitions, deposits, melts,
//! idempotency caches, recovery hints, and Hot/Cold vault UTXOs.

use std::collections::{BTreeSet, VecDeque};
use std::path::Path;

use redb::backends::InMemoryBackend;
use redb::{Database, ReadableTable, TableDefinition, WriteTransaction};
use serde::{Deserialize, Serialize};

use scruple_cash_core::{
    empty_roots, merkle_leaf_hash, merkle_node_hash, FederationStatus, GuardianSignature, Hash32,
    HintTag, MeltSpeed, MeltState, MintQuote, MintQuoteState, MintResponse, NullifierState,
    RecoveryHintEnvelope, RestoreHintEntry, RetiredTreeInfo, SwapResponse, TreeState,
    MAX_TREE_LEAVES, ROLLING_ROOT_WINDOW, TREE_DEPTH,
};

use crate::distributed::{BftLogEntry, BftReplicaState};
use crate::error::{FedError, FedResult};
use crate::l1_tx::{MultisigDescriptor, OutPoint, PartialInput, Transaction};
use crate::vault::{IsolatedHotSigner, VaultTier, VaultUtxoRecord};

// --- Normative SIP-0002 `redb` Table Definitions ---

pub const EPOCHS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("EPOCHS_TABLE");
pub const FED_DEPOSITS_TABLE: TableDefinition<&str, &[u8]> =
    TableDefinition::new("FED_DEPOSITS_TABLE");
pub const MERKLE_TREES_TABLE: TableDefinition<(u32, u8, u32), [u8; 32]> =
    TableDefinition::new("MERKLE_TREES_TABLE");
pub const MERKLE_TREE_META_TABLE: TableDefinition<u32, &[u8]> =
    TableDefinition::new("MERKLE_TREE_META_TABLE");
pub const SPENT_NULLIFIERS_TABLE: TableDefinition<(u32, &[u8]), u64> =
    TableDefinition::new("SPENT_NULLIFIERS_TABLE");
pub const PENDING_NULLIFIERS_TABLE: TableDefinition<(u32, &[u8]), &str> =
    TableDefinition::new("PENDING_NULLIFIERS_TABLE");
pub const MELTS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("MELTS_TABLE");
pub const SWAP_IDEMPOTENCY_TABLE: TableDefinition<&str, &[u8]> =
    TableDefinition::new("SWAP_IDEMPOTENCY_TABLE");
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
const VAULT_KEY_HOT_SIGNER: &str = "signer:hot";
const BFT_LOCK_KEY: &str = "lock";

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
                .open_table(SWAP_IDEMPOTENCY_TABLE)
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
        }
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn begin_write(&self) -> FedResult<WriteTransaction> {
        self.db
            .begin_write()
            .map_err(|e| FedError::Storage(e.to_string()))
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

    pub fn list_bft_log_from(&self, from_seq: u64, limit: usize) -> FedResult<Vec<BftLogEntry>> {
        self.list_bft_log_from_budget(from_seq, limit, usize::MAX)
    }

    /// Return up to `max_entries` committed `BftLogEntry` records starting at `from_seq` while
    /// keeping total serialized JSON byte size within `max_bytes` (always returns at least 1 entry
    /// when `max_entries > 0` and `from_seq` exists so a single large entry never stalls sync).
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
            let (_, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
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
        let mut tbl = wtx
            .open_table(FED_DEPOSITS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(quote.quote_id.as_str(), bytes.as_slice())
            .map_err(|e| FedError::Storage(e.to_string()))?;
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
    /// Counts both `Unpaid` and `SeenMempool` (pre-confirmation) so distributed BFT validation
    /// remains 100% deterministic regardless of local mempool or confirmation progress state.
    pub fn count_active_unpaid_deposits(&self, now_unix: u64) -> FedResult<usize> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(FED_DEPOSITS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let mut count = 0usize;
        for item in tbl.iter().map_err(|e| FedError::Storage(e.to_string()))? {
            let (_, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
            let q: StoredDepositQuote = serde_json::from_slice(val.value())
                .map_err(|e| FedError::Storage(format!("decode deposit quote: {e}")))?;
            if matches!(
                q.state,
                MintQuoteState::Unpaid | MintQuoteState::SeenMempool
            ) && now_unix <= q.expiry_unix
            {
                count += 1;
            }
        }
        Ok(count)
    }

    pub fn count_active_unpaid_melts(&self, now_unix: u64) -> FedResult<usize> {
        let rtx = self
            .db
            .begin_read()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let tbl = rtx
            .open_table(MELTS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        let mut count = 0usize;
        for item in tbl.iter().map_err(|e| FedError::Storage(e.to_string()))? {
            let (_, val) = item.map_err(|e| FedError::Storage(e.to_string()))?;
            let m: StoredMeltRecord = serde_json::from_slice(val.value())
                .map_err(|e| FedError::Storage(format!("decode melt record: {e}")))?;
            if m.state == MeltState::Unpaid && now_unix <= m.expiry_unix {
                count += 1;
            }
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
        let mut tbl = wtx
            .open_table(MELTS_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(melt.quote_id.as_str(), bytes.as_slice())
            .map_err(|e| FedError::Storage(e.to_string()))?;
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

    pub fn load_swap_idempotency_in_wtx(
        wtx: &WriteTransaction,
        request_id: &str,
        in_tree_id: u32,
        nf0: &Hash32,
    ) -> FedResult<Option<StoredSwapIdempotency>> {
        let tbl = wtx
            .open_table(SWAP_IDEMPOTENCY_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        for key in [
            Self::swap_req_key(request_id),
            Self::swap_nf_key(in_tree_id, nf0),
        ] {
            if let Some(guard) = tbl
                .get(key.as_str())
                .map_err(|e| FedError::Storage(e.to_string()))?
            {
                let entry: StoredSwapIdempotency = serde_json::from_slice(guard.value())
                    .map_err(|e| FedError::Storage(format!("decode swap idempotency: {e}")))?;
                return Ok(Some(entry));
            }
        }
        Ok(None)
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
        for key in [
            Self::swap_req_key(request_id),
            Self::swap_nf_key(in_tree_id, nf0),
        ] {
            if let Some(guard) = tbl
                .get(key.as_str())
                .map_err(|e| FedError::Storage(e.to_string()))?
            {
                let entry: StoredSwapIdempotency = serde_json::from_slice(guard.value())
                    .map_err(|e| FedError::Storage(format!("decode swap idempotency: {e}")))?;
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    pub fn write_swap_idempotency_in_wtx(
        wtx: &WriteTransaction,
        request_id: &str,
        in_tree_id: u32,
        nf0: &Hash32,
        entry: &StoredSwapIdempotency,
    ) -> FedResult<()> {
        let bytes = serde_json::to_vec(entry)
            .map_err(|e| FedError::Storage(format!("encode swap idempotency: {e}")))?;
        let mut tbl = wtx
            .open_table(SWAP_IDEMPOTENCY_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(Self::swap_req_key(request_id).as_str(), bytes.as_slice())
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(
            Self::swap_nf_key(in_tree_id, nf0).as_str(),
            bytes.as_slice(),
        )
        .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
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
        for key in [
            Self::swap_req_key(request_id),
            Self::swap_nf_key(in_tree_id, nf0),
        ] {
            if let Some(guard) = tbl
                .get(key.as_str())
                .map_err(|e| FedError::Storage(e.to_string()))?
            {
                let entry: StoredMeltIdempotency = serde_json::from_slice(guard.value())
                    .map_err(|e| FedError::Storage(format!("decode melt idempotency: {e}")))?;
                return Ok(Some(entry));
            }
        }
        Ok(None)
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
        let mut tbl = wtx
            .open_table(MELT_IDEMPOTENCY_TABLE)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(Self::swap_req_key(request_id).as_str(), bytes.as_slice())
            .map_err(|e| FedError::Storage(e.to_string()))?;
        tbl.insert(
            Self::swap_nf_key(in_tree_id, nf0).as_str(),
            bytes.as_slice(),
        )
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
