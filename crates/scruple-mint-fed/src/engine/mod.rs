//! High-level `FederationEngine` implementing the full SIP-0002 v1.1 BFT federation state machine,
//! ACID `redb` persistence, Hot/Cold `xsl2:` vault custody, confirmation-gated atomic melt payouts,
//! 30-day late-deposit monitoring, 75% Merkle tree rotation & sunset pruning, and ML-DSA-65 quorum
//! attestations across Scruple `Mainnet`, `Testnet`, and `Devnet`.

mod bft;
mod ecash;
mod l1_sync;
mod melt_batch;
#[cfg(test)]
mod tests;

pub(crate) use ecash::extract_claimed_htlc_preimages;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use scruple_cash_core::{
    compute_federation_id, compute_mint_quote_attestation_digest_for, format_address_bech32m,
    validate_federation_quorum, CheckStateRequest, CheckStateResponse, CustodyConfig, CustodyMode,
    FederationInfo, FederationStatus, FeePolicy, GuardianDescriptor, GuardianSignature, Hash32,
    L1Policy, MeltSpeed, MeltState, MerklePathResponse, MerkleRootResponse, MerkleSubtreeResponse,
    MintLimits, MintQuote, MintQuoteState, Network, RecoveryHintEnvelope, RestoreRequest,
    RestoreResponse, TreeState, TreesInfo, DUST_FLOOR, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256,
    LOCK_TAG_P2PK, MAX_CHECKSTATE_BATCH, MAX_NOTE_AMOUNT_EXCLUSIVE, MAX_RESTORE_BATCH,
    MAX_STARK_PROOF_BYTES, MAX_TREE_LEAVES, SUITE_PQ_STARK_BLAKE3, TREE_ROTATION_THRESHOLD_LEAVES,
};

use crate::bft::{
    ConsensusClock, EpochAttestation, GuardianQuorum, ScrupleCashZkVerifier, StarkVerifier,
    DEFAULT_MAX_CLOCK_STEP_SECS,
};
use crate::distributed::{BftLogEntry, BftReplicaState};
use crate::error::{FedError, FedResult};
use crate::l1_tx::OutPoint;
use crate::rpc_client::ScrupleL1Rpc;
use crate::storage::{
    FedStorage, MeltBatchState, PrunedTreeSnapshot, StoragePruneReport, StoredDepositQuote,
    StoredEpochHeader, StoredFederationState, StoredMeltBatch, StoredMeltRecord, StoredTreeMeta,
    StoredVaultTransfer, VaultTransferState, EPOCHS_INLINE_PRUNE_LIMIT, EPOCHS_TABLE_KEEP_TAIL,
};
use crate::vault::{
    ConservationInputs, HotSignerPolicy, IsolatedHotSigner, VaultKeyManager, VaultTier,
    VaultUtxoRecord,
};

/// Default bucket height (`2^10 = 1,024` leaves) for privacy-preserving `/v1/merkle/subtree`.
pub const DEFAULT_SUBTREE_BUCKET_HEIGHT: u8 = 10;

/// Minimum Mainnet sunset window for retired Merkle trees (180 days per SIP-0002 §5.3).
pub const MIN_MAINNET_TREE_SUNSET_SECS: u64 = 180 * 86_400;

/// Default sunset window for retired Merkle trees (365 days per SIP-0002 §5.3).
pub const DEFAULT_TREE_SUNSET_SECS: u64 = 365 * 86_400;

/// Minimum Mainnet guardian rotation migration grace period (90 days per SIP-0002 §5.4).
pub const MIN_MAINNET_MIGRATION_GRACE_SECS: u64 = 90 * 86_400;

/// Default late-deposit monitoring window (30 days per SIP-0002 §6.2).
pub const DEFAULT_LATE_DEPOSIT_MONITOR_SECS: u64 = 30 * 86_400;

/// Default maximum number of concurrent active unpaid mint quotes (H1 HD-pool exhaustion cap).
pub const DEFAULT_MAX_ACTIVE_UNPAID_MINT_QUOTES: usize = 128;

/// Default maximum number of concurrent active unpaid melt quotes (anti-DoS table/epoch cap).
pub const DEFAULT_MAX_ACTIVE_UNPAID_MELT_QUOTES: usize = 256;

/// Maximum concurrent active unpaid melt quotes targeting the same recipient L1 address (M-02).
/// Prevents a single attacker address from exhausting the global unpaid melt quote cap even across
/// many source IPs/proxies.
pub const DEFAULT_MAX_ACTIVE_UNPAID_MELT_QUOTES_PER_ADDR: usize = 16;

/// Default maximum number of signed `DepositObservation`s returned per poll (bounds CPU + payload).
pub const DEFAULT_MAX_DEPOSIT_OBS_PER_POLL: usize = 32;

/// Number of address hashes batched per `utxos` L1 JSON-RPC call.
pub(super) const UTXOS_BATCH_CHUNK: usize = 256;

/// Number of address hashes batched per `address_history` L1 JSON-RPC call.
pub(super) const ADDRESS_HISTORY_BATCH_CHUNK: usize = 32;

/// Page size per batched `address_history` L1 JSON-RPC call.
pub(super) const ADDRESS_HISTORY_PAGE_LIMIT: usize = 256;

/// Maximum number of `<= max_mint_grains` quotes a single oversized L1 deposit may auto-split
/// into atomically inside one `ConfirmDeposit` epoch (bounds `CommitQc` ML-DSA-65 signature
/// payload well below the 2 MiB peer catch-up log budget).
pub const MAX_DEPOSIT_SPLIT_CHUNKS: usize = 16;

/// Maximum distance a proposed `ProposeMeltBatch` sequence (`mb_<seq>`) may run ahead of a
/// guardian's local `next_batch_seq`. Committing a batch advances every guardian's counter past
/// its sequence, so without this bound a single faulty leader could propose `mb_ffffffffffffffff`
/// and pin every counter at `u64::MAX`, making every later batch id collide and stalling payouts.
pub const MAX_MELT_BATCH_SEQ_SKEW: u64 = 1_024;

/// Parse the sequence number of a canonical melt batch id: `mb_` followed by exactly 16
/// lowercase hex digits. Returns `None` for any other form.
pub(crate) fn parse_melt_batch_seq(batch_id: &str) -> Option<u64> {
    let hex_seq = batch_id.strip_prefix("mb_")?;
    if hex_seq.len() != 16
        || !hex_seq
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    u64::from_str_radix(hex_seq, 16).ok()
}

/// Configuration for initializing a `FederationEngine`.
#[derive(Debug, Clone)]
pub struct FederationConfig {
    pub network: Network,
    pub suite_id: u8,
    pub custody_mode: CustodyMode,
    pub threshold: u8,
    pub guardians: Vec<GuardianDescriptor>,
    pub fees: FeePolicy,
    pub limits: MintLimits,
    pub l1_policy: L1Policy,
    pub hot_signer_policy: HotSignerPolicy,
    pub mint_quote_ttl_secs: u64,
    pub melt_quote_ttl_secs: u64,
    pub rbf_retry_interval_secs: u64,
    pub rbf_fee_step_grains: u64,
    pub tree_sunset_secs: u64,
    pub max_tree_age_epochs: Option<u64>,
    pub max_clock_step_secs: u64,
    pub initial_epoch_timestamp: u64,
    pub max_active_unpaid_mint_quotes: usize,
    pub max_active_unpaid_melt_quotes: usize,
    /// Operator rolling-upgrade safety flag controlling Lightning-compatible SHA-256 HTLC locks
    /// (tag `0x03`). Defaults to `false` for safe opt-in rolling upgrades across existing
    /// federations: when `false`, `/v1/info` advertises `[0x01, 0x02]` (matching legacy guardians)
    /// and swap/melt lock verification rejects `LockDescriptor::HtlcSha256` before BFT commit.
    /// Fresh federations created via `init-federation` / `assemble-federation` explicitly enable
    /// this flag unless `--disable-sha256-htlc` is passed.
    pub enable_sha256_htlc: bool,
}

impl FederationConfig {
    /// Construct sensible defaults for a given Scruple `Network` (`Mainnet`, `Testnet`, or `Devnet`).
    pub fn default_for_network(
        network: Network,
        threshold: u8,
        guardians: Vec<GuardianDescriptor>,
        initial_epoch_timestamp: u64,
    ) -> Self {
        let net_params = network.params();
        let custody_mode = if threshold == 1 && guardians.len() == 1 {
            CustodyMode::SingleNodeDev
        } else {
            CustodyMode::FederatedXsl2Tiered
        };
        let tree_sunset_secs = match network {
            Network::Mainnet => DEFAULT_TREE_SUNSET_SECS,
            Network::Testnet => 30 * 86_400,
            Network::Devnet => 3_600,
        };
        Self {
            network,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            custody_mode,
            threshold,
            guardians,
            fees: FeePolicy {
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 5_000,
            },
            limits: MintLimits {
                min_mint_grains: DUST_FLOOR,
                max_mint_grains: 100_000_000_000,
                min_melt_grains: DUST_FLOOR,
                max_melt_grains: 50_000_000_000,
                max_stark_proof_bytes: MAX_STARK_PROOF_BYTES,
                max_total_deposits_grains: None,
            },
            l1_policy: L1Policy {
                standard_confirmations: net_params.default_standard_confirmations,
                fast_confirmations: None,
                fast_mint_max_grains: 0,
                melt_batch_interval_secs: 120,
                melt_timeout_secs: 86_400,
                late_deposit_monitor_secs: DEFAULT_LATE_DEPOSIT_MONITOR_SECS,
            },
            hot_signer_policy: HotSignerPolicy::default(),
            mint_quote_ttl_secs: 900,
            melt_quote_ttl_secs: 3_600,
            rbf_retry_interval_secs: 600,
            rbf_fee_step_grains: 2_000,
            tree_sunset_secs,
            max_tree_age_epochs: None,
            max_clock_step_secs: DEFAULT_MAX_CLOCK_STEP_SECS,
            initial_epoch_timestamp,
            max_active_unpaid_mint_quotes: DEFAULT_MAX_ACTIVE_UNPAID_MINT_QUOTES,
            max_active_unpaid_melt_quotes: DEFAULT_MAX_ACTIVE_UNPAID_MELT_QUOTES,
            enable_sha256_htlc: false,
        }
    }

    /// Return the canonical conditional lock descriptor wire tags advertised by this config.
    pub fn supported_lock_tags(&self) -> Vec<u8> {
        if self.enable_sha256_htlc {
            vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256]
        } else {
            vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]
        }
    }

    pub fn validate(&self) -> FedResult<Hash32> {
        let n = u8::try_from(self.guardians.len())
            .map_err(|_| FedError::InvalidRequest("too many guardians".into()))?;
        validate_federation_quorum(self.custody_mode, self.threshold, n)?;
        let fed_id = compute_federation_id(self.threshold, n, self.suite_id, &self.guardians)?;
        if self.limits.min_mint_grains < DUST_FLOOR || self.limits.min_melt_grains < DUST_FLOOR {
            return Err(FedError::InvalidRequest(format!(
                "min_mint_grains and min_melt_grains must be >= DUST_FLOOR ({DUST_FLOOR})"
            )));
        }
        if self.limits.min_mint_grains > self.limits.max_mint_grains
            || self.limits.min_melt_grains > self.limits.max_melt_grains
        {
            return Err(FedError::InvalidRequest("invalid min/max limits".into()));
        }
        if self.limits.max_mint_grains >= MAX_NOTE_AMOUNT_EXCLUSIVE
            || self.limits.max_melt_grains >= MAX_NOTE_AMOUNT_EXCLUSIVE
        {
            return Err(FedError::InvalidRequest(format!(
                "max_mint_grains and max_melt_grains must be < 2^62 ({MAX_NOTE_AMOUNT_EXCLUSIVE})"
            )));
        }
        if let Some(cap) = self.limits.max_total_deposits_grains {
            if cap < self.limits.min_mint_grains {
                return Err(FedError::InvalidRequest(format!(
                    "max_total_deposits_grains ({cap}) must be >= min_mint_grains ({})",
                    self.limits.min_mint_grains
                )));
            }
        }
        if self.l1_policy.standard_confirmations == 0 {
            return Err(FedError::InvalidRequest(
                "standard_confirmations must be >= 1".into(),
            ));
        }
        if self.l1_policy.late_deposit_monitor_secs < DEFAULT_LATE_DEPOSIT_MONITOR_SECS
            && self.network == Network::Mainnet
        {
            return Err(FedError::InvalidRequest(
                "Mainnet late_deposit_monitor_secs must be >= 30 days (2,592,000 s)".into(),
            ));
        }
        if self.network == Network::Mainnet && self.tree_sunset_secs < MIN_MAINNET_TREE_SUNSET_SECS
        {
            return Err(FedError::InvalidRequest(
                "Mainnet tree_sunset_secs must be >= 180 days".into(),
            ));
        }
        Ok(fed_id)
    }

    /// Compute a canonical 32-byte BLAKE3 fingerprint committing to all consensus-relevant policy
    /// settings (confirmations, limits, deposit cap, fees, hot signer policy, and TTL/pruning
    /// parameters) without altering `federation_id`.
    ///
    /// Operators compare `policy_fingerprint` out-of-band alongside `federation_id` during
    /// `assemble-federation` and `status` to catch policy drift across guardians before launch.
    pub fn policy_fingerprint(&self) -> Hash32 {
        let mut h = blake3::Hasher::new();
        h.update(b"scruple-ecash-policy-v1");
        let net_tag: u8 = match self.network {
            Network::Mainnet => 0x01,
            Network::Testnet => 0x02,
            Network::Devnet => 0x03,
        };
        let mode_tag: u8 = match self.custody_mode {
            CustodyMode::SingleNodeDev => 0x01,
            CustodyMode::FederatedXsl2Tiered => 0x02,
        };
        h.update(&[net_tag, self.suite_id, mode_tag, self.threshold]);

        fn push_opt_u64(h: &mut blake3::Hasher, v: Option<u64>) {
            match v {
                Some(x) => {
                    h.update(&[1u8]);
                    h.update(&x.to_le_bytes());
                }
                None => {
                    h.update(&[0u8]);
                }
            }
        }

        // FeePolicy
        h.update(&self.fees.swap_fee_grains.to_le_bytes());
        h.update(&self.fees.min_melt_fee_reserve_grains.to_le_bytes());

        // MintLimits
        h.update(&self.limits.min_mint_grains.to_le_bytes());
        h.update(&self.limits.max_mint_grains.to_le_bytes());
        h.update(&self.limits.min_melt_grains.to_le_bytes());
        h.update(&self.limits.max_melt_grains.to_le_bytes());
        h.update(&(self.limits.max_stark_proof_bytes as u64).to_le_bytes());
        push_opt_u64(&mut h, self.limits.max_total_deposits_grains);

        // L1Policy
        h.update(&self.l1_policy.standard_confirmations.to_le_bytes());
        push_opt_u64(&mut h, self.l1_policy.fast_confirmations);
        h.update(&self.l1_policy.fast_mint_max_grains.to_le_bytes());
        h.update(&self.l1_policy.melt_batch_interval_secs.to_le_bytes());
        h.update(&self.l1_policy.melt_timeout_secs.to_le_bytes());
        h.update(&self.l1_policy.late_deposit_monitor_secs.to_le_bytes());

        // HotSignerPolicy
        h.update(&self.hot_signer_policy.hot_pool_cap_grains.to_le_bytes());
        h.update(
            &self
                .hot_signer_policy
                .hot_refill_threshold_grains
                .to_le_bytes(),
        );
        h.update(
            &self
                .hot_signer_policy
                .hot_hourly_rate_limit_grains
                .to_le_bytes(),
        );
        h.update(
            &self
                .hot_signer_policy
                .hot_daily_rate_limit_grains
                .to_le_bytes(),
        );
        h.update(
            &self
                .hot_signer_policy
                .fee_rate_grains_per_byte
                .to_le_bytes(),
        );
        h.update(&self.hot_signer_policy.min_tx_fee_grains.to_le_bytes());
        h.update(&self.hot_signer_policy.max_rbf_fee_grains.to_le_bytes());

        // Consensus-relevant tuning fields
        h.update(&self.mint_quote_ttl_secs.to_le_bytes());
        h.update(&self.melt_quote_ttl_secs.to_le_bytes());
        h.update(&self.rbf_retry_interval_secs.to_le_bytes());
        h.update(&self.rbf_fee_step_grains.to_le_bytes());
        h.update(&self.tree_sunset_secs.to_le_bytes());
        push_opt_u64(&mut h, self.max_tree_age_epochs);
        h.update(&self.max_clock_step_secs.to_le_bytes());
        h.update(&(self.max_active_unpaid_mint_quotes as u64).to_le_bytes());
        h.update(&(self.max_active_unpaid_melt_quotes as u64).to_le_bytes());
        h.update(&[u8::from(self.enable_sha256_htlc)]);

        *h.finalize().as_bytes()
    }
}

/// Summary returned by `FederationEngine::tick_l1_sync`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1SyncReport {
    pub l1_height: u64,
    pub deposits_seen_mempool: usize,
    pub deposits_paid: usize,
    #[serde(default)]
    pub deposits_exceeding_split_cap: usize,
    pub late_deposits_reopened: usize,
    pub deposits_expired: usize,
    pub deposits_double_spend_detected: usize,
    pub fast_reorgs_absorbed: usize,
    pub batches_confirmed: usize,
    pub batches_retried: usize,
    pub batches_rbf_bumped: usize,
    pub batches_invalidating: usize,
    pub batches_refunded: usize,
    #[serde(default)]
    pub trees_auto_pruned: usize,
    #[serde(default)]
    pub vault_transfers_confirmed: usize,
    pub cold_vault_balance_grains: u64,
    pub hot_pool_balance_grains: u64,
}

/// Summary returned by `FederationEngine::tick_melt_batch`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeltBatchReport {
    pub batch_id: Option<String>,
    pub l1_txid: Option<Hash32>,
    pub melts_broadcast: usize,
    pub melts_awaiting_refill: usize,
    pub total_payout_grains: u64,
    pub fee_grains: u64,
    pub surplus_sweep_txid: Option<Hash32>,
}

/// Public solvency & circuit-breaker audit snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolvencySnapshot {
    pub confirmed_cold_utxos_grains: u64,
    pub confirmed_hot_utxos_grains: u64,
    pub total_minted_grains: u64,
    pub total_confirmed_melted_grains: u64,
    pub total_swap_fees_grains: u64,
    pub fee_reserve_grains: u64,
    pub is_solvent: bool,
    pub deficit_grains: u128,
    pub circuit_breaker_tripped: bool,
    pub circuit_breaker_reason: Option<String>,
    pub fast_confirmations_paused: bool,
}

/// Publicly verifiable on-chain UTXO backing a Cold Reserve or Hot Payout Pool vault address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultReserveUtxo {
    pub tier: VaultTier,
    pub derivation_index: u32,
    pub address: String,
    #[serde(with = "scruple_cash_core::serde_hex::hex32")]
    pub txid: Hash32,
    pub height: u64,
    pub tx_index: u32,
    pub out_index: u32,
    pub amount_grains: u64,
    pub mature: bool,
    pub reserved: bool,
}

/// Publicly verifiable balance summary for a tracked Cold Reserve or Hot Payout Pool address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultAddressSummary {
    pub tier: VaultTier,
    pub derivation_index: u32,
    pub address: String,
    pub balance_grains: u64,
    pub utxo_count: usize,
}

/// Complete public proof-of-reserves & solvency snapshot combining `SolvencySnapshot`,
/// active Merkle tree metadata, tracked Cold/Hot vault addresses, and confirmed on-chain UTXOs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultReservesSnapshot {
    pub solvency: SolvencySnapshot,
    pub active_tree_id: u32,
    pub active_tree_leaf_count: u32,
    #[serde(with = "scruple_cash_core::serde_hex::hex32")]
    pub active_tree_root: Hash32,
    pub cold_addresses: Vec<VaultAddressSummary>,
    pub hot_addresses: Vec<VaultAddressSummary>,
    pub cold_utxos: Vec<VaultReserveUtxo>,
    pub hot_utxos: Vec<VaultReserveUtxo>,
    pub hot_hourly_outflow_grains: u64,
    pub hot_daily_outflow_grains: u64,
}

pub(super) struct EngineMutable {
    pub(super) vault_keys: VaultKeyManager,
    pub(super) hot_signer: IsolatedHotSigner,
    pub(super) clock: ConsensusClock,
}

/// Thread-safe SIP-0002 v1.1 Federation Engine ready for direct exposure by `scruple-mint-api`.
pub struct FederationEngine<R: ScrupleL1Rpc, V: StarkVerifier = ScrupleCashZkVerifier> {
    pub(super) config: FederationConfig,
    pub(super) federation_id: Hash32,
    pub(super) quorum: GuardianQuorum,
    pub(super) storage: FedStorage,
    pub(super) rpc: R,
    pub(super) verifier: V,
    pub(super) inner: Mutex<EngineMutable>,
}

impl<R: ScrupleL1Rpc, V: StarkVerifier> FederationEngine<R, V> {
    /// Initialize or resume a `FederationEngine` from `storage`.
    pub fn new(
        config: FederationConfig,
        quorum: GuardianQuorum,
        vault_keys: VaultKeyManager,
        storage: FedStorage,
        rpc: R,
        verifier: V,
    ) -> FedResult<Self> {
        let federation_id = config.validate()?;
        if quorum.threshold != config.threshold || quorum.guardians.len() != config.guardians.len()
        {
            return Err(FedError::Quorum(
                "GuardianQuorum does not match FederationConfig".into(),
            ));
        }

        let (state, hot_signer) = match storage.load_fed_state()? {
            Some(existing) => {
                if existing.federation_id != federation_id {
                    return Err(FedError::Conflict(
                        "persisted database belongs to a different federation_id".into(),
                    ));
                }
                let _ = storage.backfill_pending_melt_htlc_preimages()?;
                let signer = match storage.load_hot_signer()? {
                    Some(mut signer) => {
                        // Sync policy parameters from the active FederationConfig so restarts with
                        // updated limits/fees (or CLI overrides) enforce the same HotSignerPolicy
                        // as GET /v1/info, policy_fingerprint(), and freshly synced guardians,
                        // while strictly preserving persisted outflow_log and circuit_breaker_reason.
                        if signer.policy != config.hot_signer_policy {
                            signer.policy = config.hot_signer_policy.clone();
                            let wtx = storage.begin_write()?;
                            FedStorage::write_hot_signer_in_wtx(&wtx, &signer)?;
                            commit_wtx(wtx)?;
                        }
                        signer
                    }
                    None => {
                        let signer = IsolatedHotSigner::new(config.hot_signer_policy.clone());
                        let wtx = storage.begin_write()?;
                        FedStorage::write_hot_signer_in_wtx(&wtx, &signer)?;
                        commit_wtx(wtx)?;
                        signer
                    }
                };
                (existing, signer)
            }
            None => {
                let init_state = StoredFederationState {
                    federation_id,
                    status: FederationStatus::Active,
                    migration_target_fed_id: None,
                    migration_deadline_unix: None,
                    active_tree_id: 0,
                    epoch_id: 0,
                    epoch_timestamp: config.initial_epoch_timestamp,
                    next_cold_index: 1, // index 0 reserved for primary Cold Vault addr
                    next_hot_index: 1,  // index 0 reserved for primary Hot Pool addr
                    next_quote_seq: 1,
                    next_batch_seq: 1,
                    total_minted_grains: 0,
                    total_confirmed_melted_grains: 0,
                    total_swap_fees_grains: 0,
                    fee_reserve_grains: 0,
                    fast_confirmations_paused: false,
                };
                let tree0 = StoredTreeMeta::new_active(0, 0);
                let init_att = EpochAttestation {
                    federation_id,
                    epoch_id: 0,
                    epoch_timestamp: init_state.epoch_timestamp,
                    tree_id: 0,
                    leaf_count: 0,
                    anchor_root: tree0.current_root,
                };
                let sigs = if quorum.is_distributed_single_key() {
                    vec![quorum.sign_local_digest(&init_att.digest())?]
                } else {
                    quorum.attest_epoch(&init_att)?
                };
                let epoch0 = StoredEpochHeader {
                    epoch_id: 0,
                    epoch_timestamp: init_state.epoch_timestamp,
                    active_tree_id: 0,
                    tree_id: 0,
                    leaf_count: 0,
                    anchor_root: tree0.current_root,
                    guardian_sigs: sigs,
                };
                let signer = IsolatedHotSigner::new(config.hot_signer_policy.clone());
                let replica_state = BftReplicaState::genesis(&federation_id);

                let wtx = storage.begin_write()?;
                FedStorage::write_fed_state(&wtx, &init_state)?;
                FedStorage::write_tree_meta(&wtx, &tree0)?;
                FedStorage::write_epoch(&wtx, &epoch0)?;
                FedStorage::write_hot_signer_in_wtx(&wtx, &signer)?;
                FedStorage::write_bft_replica_state_in_wtx(&wtx, &replica_state)?;
                commit_wtx(wtx)?;
                (init_state, signer)
            }
        };

        // Re-derive any previously allocated deposit/change addresses into VaultKeyManager's cache.
        let mut vault_keys = vault_keys;
        for idx in 0..state.next_cold_index {
            let _ = vault_keys.derive_address(VaultTier::ColdReserve, idx);
        }
        for idx in 0..state.next_hot_index {
            let _ = vault_keys.derive_address(VaultTier::HotPayoutPool, idx);
        }

        let clock = ConsensusClock::new(state.epoch_timestamp, config.max_clock_step_secs);

        Ok(Self {
            config,
            federation_id,
            quorum,
            storage,
            rpc,
            verifier,
            inner: Mutex::new(EngineMutable {
                vault_keys,
                hot_signer,
                clock,
            }),
        })
    }

    pub fn federation_id(&self) -> Hash32 {
        self.federation_id
    }

    pub fn policy_fingerprint(&self) -> Hash32 {
        self.config.policy_fingerprint()
    }

    pub fn network(&self) -> Network {
        self.config.network
    }

    pub fn quorum(&self) -> &GuardianQuorum {
        &self.quorum
    }

    pub fn rpc(&self) -> &R {
        &self.rpc
    }

    pub fn config(&self) -> &FederationConfig {
        &self.config
    }

    /// Check whether a `GovernanceCert` digest has already been committed (#9).
    pub fn is_gov_cert_used(&self, cert_digest: &Hash32) -> FedResult<bool> {
        self.storage.is_gov_cert_used(cert_digest)
    }

    /// Return whether any currently indexed unpaid quote has `expiry_unix < wall_now` while the
    /// BFT consensus clock is still `<= expiry_unix` (allows the gateway to nudge `AdvanceClock`
    /// before rejecting a quote creation for cap saturation, M-02).
    pub fn has_wall_expired_unpaid_quotes(&self, is_mint: bool, wall_now: u64) -> FedResult<bool> {
        let state = self.load_state()?;
        if wall_now <= state.epoch_timestamp {
            return Ok(false);
        }
        let earliest = if is_mint {
            self.storage.earliest_unpaid_deposit_expiry()?
        } else {
            self.storage.earliest_unpaid_melt_expiry()?
        };
        Ok(earliest.is_some_and(|exp| exp < wall_now))
    }

    /// Return whether fast confirmations are currently paused due to a detected L1 reorg/double-spend (H3).
    pub fn is_fast_confirmations_paused(&self) -> FedResult<bool> {
        Ok(self.load_state()?.fast_confirmations_paused)
    }

    /// Maximum total grains accepted in a single `ConfirmDeposit` observation before hitting the
    /// per-epoch auto-split chunk cap (`max_mint_grains * MAX_DEPOSIT_SPLIT_CHUNKS`).
    pub fn max_confirmable_deposit_grains(&self) -> u64 {
        self.config
            .limits
            .max_mint_grains
            .saturating_mul(MAX_DEPOSIT_SPLIT_CHUNKS as u64)
    }

    /// Verify that a [`MintQuote`] carries `>= M` distinct valid ML-DSA-65 guardian signatures
    /// over [`compute_mint_quote_attestation_digest_for`] (C7, #5 bounded sig vector).
    pub fn verify_mint_quote_sigs(&self, quote: &MintQuote) -> FedResult<()> {
        let digest = compute_mint_quote_attestation_digest_for(
            &self.federation_id,
            &quote.quote_id,
            &quote.address,
            quote.amount_grains,
            quote.expiry_unix,
            quote.claim_pubkey.as_ref(),
        );
        let label = format!("MintQuote {} guardian_sigs", quote.quote_id);
        let valid = self.count_distinct_quorum(&quote.guardian_sigs, &label, |gs| {
            self.quorum
                .verify_single_sig(gs.guardian_id, &digest, &gs.signature)
                .ok()
                .map(|()| gs.guardian_id)
        })?;
        if valid < self.quorum.threshold as usize {
            return Err(FedError::Quorum(format!(
                "MintQuote {} has {} valid ML-DSA-65 sigs, need >= {}",
                quote.quote_id, valid, self.quorum.threshold
            )));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // 1. Discovery, Merkle, Nullifier, & Recovery endpoints (§6.1, §6.5)
    // -----------------------------------------------------------------------

    /// `GET /v1/info`
    pub fn info(&self) -> FedResult<FederationInfo> {
        let state = self.load_state()?;
        let trees = self.storage.list_all_tree_metas()?;
        let retired_trees = trees
            .iter()
            .filter_map(StoredTreeMeta::to_retired_info)
            .collect();

        let (cold_vault_addrs, hot_pool_addrs) = {
            let guard = self.inner.lock().unwrap();
            (
                guard.vault_keys.tracked_addresses(VaultTier::ColdReserve),
                guard.vault_keys.tracked_addresses(VaultTier::HotPayoutPool),
            )
        };

        let mut l1_policy = self.config.l1_policy.clone();
        if state.fast_confirmations_paused {
            l1_policy.fast_confirmations = None;
        }

        Ok(FederationInfo {
            federation_id: self.federation_id,
            network: self.config.network,
            suite_id: self.config.suite_id,
            status: state.status,
            migration_target_fed_id: state.migration_target_fed_id,
            migration_deadline_unix: state.migration_deadline_unix,
            custody: CustodyConfig {
                mode: self.config.custody_mode,
                threshold: self.config.threshold,
                guardians_total: self.config.guardians.len() as u8,
                guardians: self.config.guardians.clone(),
                cold_vault_addrs,
                hot_pool_addrs,
                hot_pool_cap_grains: self.config.hot_signer_policy.hot_pool_cap_grains,
                hot_hourly_rate_limit_grains: self
                    .config
                    .hot_signer_policy
                    .hot_hourly_rate_limit_grains,
                hot_daily_rate_limit_grains: self
                    .config
                    .hot_signer_policy
                    .hot_daily_rate_limit_grains,
                hot_refill_threshold_grains: self
                    .config
                    .hot_signer_policy
                    .hot_refill_threshold_grains,
            },
            trees: TreesInfo {
                active_tree_id: state.active_tree_id,
                retired_trees,
            },
            fees: self.config.fees.clone(),
            limits: self.config.limits.clone(),
            l1_policy,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            bft_epoch_seq: self
                .storage
                .load_bft_replica_state()?
                .map(|r| r.current_epoch_seq),
            supported_lock_tags: self.config.supported_lock_tags(),
            htlc_preimage_disclosure: true,
        })
    }

    /// `GET /v1/merkle/root/{tree_id}`
    pub fn merkle_root(&self, tree_id: u32) -> FedResult<MerkleRootResponse> {
        let state = self.load_state()?;
        let meta = self
            .storage
            .load_tree_meta(tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("merkle tree {tree_id}")))?;
        if meta.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(tree_id));
        }
        let anchor_root = meta.final_root.unwrap_or(meta.current_root);
        let (epoch_id, epoch_timestamp, guardian_sigs) =
            self.attest_epoch_for_read(&state, tree_id, meta.leaf_count, anchor_root)?;
        Ok(MerkleRootResponse {
            tree_id,
            state: meta.state,
            leaf_count: meta.leaf_count,
            anchor_root,
            epoch_id,
            epoch_timestamp,
            guardian_sigs,
        })
    }

    /// `GET /v1/merkle/path/{tree_id}/{leaf_index}`
    pub fn merkle_path(&self, tree_id: u32, leaf_index: u32) -> FedResult<MerklePathResponse> {
        let state = self.load_state()?;
        let (siblings, meta) = self.storage.read_merkle_path(tree_id, leaf_index)?;
        let anchor_root = meta.final_root.unwrap_or(meta.current_root);
        let (epoch_id, epoch_timestamp, guardian_sigs) =
            self.attest_epoch_for_read(&state, tree_id, meta.leaf_count, anchor_root)?;
        Ok(MerklePathResponse {
            tree_id,
            leaf_index,
            siblings,
            anchor_root,
            epoch_id,
            epoch_timestamp,
            guardian_sigs,
        })
    }

    /// `GET /v1/merkle/subtree/{tree_id}/{bucket_index}` (normative privacy sync, 1,024-leaf buckets).
    pub fn merkle_subtree(
        &self,
        tree_id: u32,
        bucket_index: u32,
    ) -> FedResult<MerkleSubtreeResponse> {
        self.merkle_subtree_with_height(tree_id, bucket_index, DEFAULT_SUBTREE_BUCKET_HEIGHT)
    }

    /// Subtree export with configurable `bucket_height` (defaults to `10` = `1,024` leaves).
    pub fn merkle_subtree_with_height(
        &self,
        tree_id: u32,
        bucket_index: u32,
        bucket_height: u8,
    ) -> FedResult<MerkleSubtreeResponse> {
        let state = self.load_state()?;
        let (leaves, upper_siblings, meta) =
            self.storage
                .read_merkle_subtree(tree_id, bucket_index, bucket_height)?;
        let anchor_root = meta.final_root.unwrap_or(meta.current_root);
        let (epoch_id, epoch_timestamp, guardian_sigs) =
            self.attest_epoch_for_read(&state, tree_id, meta.leaf_count, anchor_root)?;
        Ok(MerkleSubtreeResponse {
            tree_id,
            bucket_index,
            bucket_height,
            leaves,
            upper_siblings,
            anchor_root,
            epoch_id,
            epoch_timestamp,
            guardian_sigs,
        })
    }

    /// `POST /v1/checkstate`
    pub fn check_state(&self, req: CheckStateRequest) -> FedResult<CheckStateResponse> {
        if req.nullifiers.len() > MAX_CHECKSTATE_BATCH {
            return Err(FedError::InvalidRequest(format!(
                "checkstate batch size {} exceeds max {MAX_CHECKSTATE_BATCH}",
                req.nullifiers.len()
            )));
        }
        let (states, preimages) = self
            .storage
            .check_nullifier_states_with_preimages(req.tree_id, &req.nullifiers)?;
        Ok(CheckStateResponse {
            tree_id: req.tree_id,
            states,
            preimages,
        })
    }

    /// `POST /v1/restore`
    pub fn restore(&self, req: RestoreRequest) -> FedResult<RestoreResponse> {
        if req.hint_tags.len() > MAX_RESTORE_BATCH {
            return Err(FedError::InvalidRequest(format!(
                "restore batch size {} exceeds max {MAX_RESTORE_BATCH}",
                req.hint_tags.len()
            )));
        }
        let hints = self.storage.lookup_recovery_hints(&req.hint_tags)?;
        Ok(RestoreResponse { hints })
    }

    // -----------------------------------------------------------------------
    // 2. Consensus Clock, Tree Rotation, Sunset Pruning, Governance & Solvency
    // -----------------------------------------------------------------------

    /// Advance the deterministic BFT consensus clock using guardian timestamp votes
    /// (`max(prev, median(votes))`, clamped by `max_clock_step_secs`).
    pub fn advance_consensus_clock(&self, guardian_timestamps: &[u64]) -> FedResult<u64> {
        let mut guard = self.inner.lock().unwrap();
        let next_ts = guard
            .clock
            .advance(guardian_timestamps, self.config.threshold)?;
        let mut state = self.load_state()?;
        state.epoch_timestamp = next_ts;
        let wtx = self.storage.begin_write()?;
        FedStorage::write_fed_state(&wtx, &state)?;
        commit_wtx(wtx)?;
        Ok(next_ts)
    }

    /// Manually advance consensus time by `delta_secs` (for deterministic tests / single-node dev).
    pub fn set_consensus_timestamp_for_test(&self, timestamp_unix: u64) -> FedResult<u64> {
        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let next_ts = timestamp_unix.max(state.epoch_timestamp);
        guard.clock.epoch_timestamp = next_ts;
        state.epoch_timestamp = next_ts;
        let wtx = self.storage.begin_write()?;
        FedStorage::write_fed_state(&wtx, &state)?;
        commit_wtx(wtx)?;
        Ok(next_ts)
    }

    /// Check the 75% capacity / max-age rotation trigger (or force rotation), retiring
    /// `active_tree_id` and opening `active_tree_id + 1`. Returns `Some(new_active_tree_id)` if rotated.
    pub fn maybe_rotate_active_tree(&self, force: bool) -> FedResult<Option<u32>> {
        let _guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let meta = self
            .storage
            .load_tree_meta(state.active_tree_id)?
            .ok_or_else(|| FedError::Storage("missing active tree meta".into()))?;
        let wtx = self.storage.begin_write()?;
        let rotated = self.maybe_rotate_tree_in_wtx(&wtx, &mut state, &meta, force)?;
        if rotated.is_some() {
            FedStorage::write_fed_state(&wtx, &state)?;
        }
        commit_wtx(wtx)?;
        Ok(rotated)
    }

    /// Prune a `RETIRED` Merkle tree once `epoch_timestamp >= sunset_unix` and no pending melts
    /// reference it, exporting a signed `PrunedTreeSnapshot` and reclaiming `MERKLE_TREES_TABLE`,
    /// `SPENT_NULLIFIERS_TABLE`, and `RECOVERY_HINTS_TABLE` partitions.
    pub fn prune_sunset_tree(&self, tree_id: u32) -> FedResult<PrunedTreeSnapshot> {
        let _guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        self.prune_sunset_tree_locked(&mut state, tree_id)
    }

    pub(super) fn validate_prune_tree_eligibility(
        &self,
        tree_id: u32,
        now_ts: u64,
    ) -> FedResult<StoredTreeMeta> {
        let meta = self
            .storage
            .load_tree_meta(tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("merkle tree {tree_id}")))?;
        if meta.state != TreeState::Retired {
            return Err(FedError::InvalidRequest(format!(
                "tree {tree_id} is {:?}; only RETIRED trees can be pruned",
                meta.state
            )));
        }
        let sunset = meta.sunset_unix.unwrap_or(u64::MAX);
        if now_ts < sunset {
            return Err(FedError::PolicyViolation(format!(
                "cannot prune tree {tree_id} before sunset_unix {sunset} (current epoch_timestamp {now_ts})"
            )));
        }
        if self.storage.has_pending_nullifiers_for_tree(tree_id)? {
            return Err(FedError::Conflict(format!(
                "tree {tree_id} still has pending melt nullifiers"
            )));
        }
        Ok(meta)
    }

    pub(super) fn prune_tree_in_wtx(
        &self,
        wtx: &redb::WriteTransaction,
        state: &mut StoredFederationState,
        tree_id: u32,
        provided_sigs: Option<&[GuardianSignature]>,
    ) -> FedResult<(PrunedTreeSnapshot, u32, Hash32)> {
        let mut meta = FedStorage::load_tree_meta_in_wtx(wtx, tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("merkle tree {tree_id}")))?;
        if FedStorage::has_inflight_melts_targeting_tree_in_wtx(wtx, tree_id)? {
            return Err(FedError::Conflict(format!(
                "tree {tree_id} still has in-flight melts targeting it"
            )));
        }
        let final_root = meta.final_root.unwrap_or(meta.current_root);
        let (pruned_nodes, pruned_nfs, pruned_hints, nf_digest) =
            FedStorage::prune_tree_partitions_in_wtx(wtx, tree_id)?;
        meta.state = TreeState::Pruned;
        meta.rolling_roots.clear();
        state.epoch_id += 1;
        let guardian_sigs =
            self.attest_or_use_sigs(state, tree_id, meta.leaf_count, final_root, provided_sigs)?;
        FedStorage::write_tree_meta(wtx, &meta)?;
        let snap = PrunedTreeSnapshot {
            tree_id,
            final_root,
            leaf_count: meta.leaf_count,
            pruned_merkle_nodes: pruned_nodes,
            pruned_spent_nullifiers: pruned_nfs,
            pruned_recovery_hints: pruned_hints,
            spent_nullifiers_digest: nf_digest,
            pruned_at_epoch: state.epoch_id,
            guardian_sigs,
        };
        Ok((snap, meta.leaf_count, final_root))
    }

    pub(super) fn prune_sunset_tree_locked(
        &self,
        state: &mut StoredFederationState,
        tree_id: u32,
    ) -> FedResult<PrunedTreeSnapshot> {
        let _ = self.validate_prune_tree_eligibility(tree_id, state.epoch_timestamp)?;
        let wtx = self.storage.begin_write()?;
        let (snap, _, _) = self.prune_tree_in_wtx(&wtx, state, tree_id, None)?;
        FedStorage::write_fed_state(&wtx, state)?;
        commit_wtx(wtx)?;
        Ok(snap)
    }

    pub(super) fn validate_enter_migrating(
        &self,
        target_fed_id: &Hash32,
        migration_deadline_unix: u64,
        now_ts: u64,
    ) -> FedResult<()> {
        if *target_fed_id == self.federation_id {
            return Err(FedError::InvalidRequest(
                "migration_target_fed_id cannot equal current federation_id".into(),
            ));
        }
        if self.config.network == Network::Mainnet {
            let min_deadline = now_ts.saturating_add(MIN_MAINNET_MIGRATION_GRACE_SECS);
            if migration_deadline_unix < min_deadline {
                return Err(FedError::PolicyViolation(
                    "Mainnet guardian rotation requires >= 90-day migration grace period".into(),
                ));
            }
        }
        Ok(())
    }

    /// Transition the federation into `MIGRATING` mode for guardian rotation (enforcing the
    /// mandatory `>= 90 days` Mainnet migration grace period per SIP-0002 §5.4).
    pub fn enter_migrating_mode(
        &self,
        target_fed_id: Hash32,
        migration_deadline_unix: u64,
    ) -> FedResult<()> {
        let _guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        self.validate_enter_migrating(
            &target_fed_id,
            migration_deadline_unix,
            state.epoch_timestamp,
        )?;
        state.status = FederationStatus::Migrating;
        state.migration_target_fed_id = Some(target_fed_id);
        state.migration_deadline_unix = Some(migration_deadline_unix);
        let wtx = self.storage.begin_write()?;
        FedStorage::write_fed_state(&wtx, &state)?;
        commit_wtx(wtx)
    }

    /// Return a real-time solvency & circuit-breaker audit snapshot.
    pub fn solvency_snapshot(&self) -> FedResult<SolvencySnapshot> {
        let batches = self.storage.list_melt_batches()?;
        let confirmed_txids = self.snapshot_confirmed_batch_txids_from_batches(&batches);
        let guard = self.inner.lock().unwrap();
        let state = self.load_state()?;
        let utxos = self.storage.list_vault_utxos()?;
        let inflight_liabilities =
            self.inflight_mined_melt_liabilities_from(&batches, &utxos, &confirmed_txids)?;
        Ok(Self::build_solvency_snapshot(
            &guard,
            &state,
            &utxos,
            inflight_liabilities,
        ))
    }

    /// Return a complete public proof-of-reserves snapshot including solvency accounting,
    /// active Merkle tree metadata, Cold/Hot vault addresses, and every confirmed vault UTXO.
    pub fn reserves_snapshot(&self) -> FedResult<VaultReservesSnapshot> {
        let batches = self.storage.list_melt_batches()?;
        let confirmed_txids = self.snapshot_confirmed_batch_txids_from_batches(&batches);
        let guard = self.inner.lock().unwrap();
        let state = self.load_state()?;
        let utxos = self.storage.list_vault_utxos()?;
        let inflight_liabilities =
            self.inflight_mined_melt_liabilities_from(&batches, &utxos, &confirmed_txids)?;
        let solvency = Self::build_solvency_snapshot(&guard, &state, &utxos, inflight_liabilities);

        let active_meta = self.storage.load_tree_meta(state.active_tree_id)?;
        let (active_tree_leaf_count, active_tree_root) = match active_meta {
            Some(meta) => (
                meta.leaf_count,
                meta.final_root.unwrap_or(meta.current_root),
            ),
            None => (0, [0u8; 32]),
        };

        let mut cold_totals: BTreeMap<String, (u64, usize)> = BTreeMap::new();
        let mut hot_totals: BTreeMap<String, (u64, usize)> = BTreeMap::new();
        let mut cold_utxos = Vec::new();
        let mut hot_utxos = Vec::new();

        for rec in &utxos {
            let address = guard
                .vault_keys
                .lookup_by_hash(&rec.utxo.output.addr_hash)
                .map(|d| d.address.clone())
                .unwrap_or_else(|| {
                    format_address_bech32m(
                        self.config.network,
                        rec.utxo.output.addr_version,
                        &rec.utxo.output.addr_hash,
                    )
                });
            let entry = VaultReserveUtxo {
                tier: rec.tier,
                derivation_index: rec.derivation_index,
                address: address.clone(),
                txid: rec.utxo.txid,
                height: rec.outpoint.height,
                tx_index: rec.outpoint.tx_index,
                out_index: rec.outpoint.out_index,
                amount_grains: rec.utxo.output.amount,
                mature: rec.mature,
                reserved: rec.reserved_by_batch.is_some(),
            };
            let (totals, list) = match rec.tier {
                VaultTier::ColdReserve => (&mut cold_totals, &mut cold_utxos),
                VaultTier::HotPayoutPool => (&mut hot_totals, &mut hot_utxos),
            };
            let agg = totals.entry(address).or_insert((0, 0));
            agg.0 = agg.0.saturating_add(rec.utxo.output.amount);
            agg.1 += 1;
            list.push(entry);
        }

        let sort_utxos = |list: &mut Vec<VaultReserveUtxo>| {
            list.sort_by(|a, b| {
                b.height
                    .cmp(&a.height)
                    .then_with(|| b.amount_grains.cmp(&a.amount_grains))
                    .then_with(|| a.tx_index.cmp(&b.tx_index))
                    .then_with(|| a.out_index.cmp(&b.out_index))
            });
        };
        sort_utxos(&mut cold_utxos);
        sort_utxos(&mut hot_utxos);

        let build_addr_summaries = |tier: VaultTier,
                                    totals: &BTreeMap<String, (u64, usize)>|
         -> Vec<VaultAddressSummary> {
            guard
                .vault_keys
                .tracked_derived_addresses(tier)
                .into_iter()
                .map(|d| {
                    let (balance_grains, utxo_count) =
                        totals.get(&d.address).copied().unwrap_or((0, 0));
                    VaultAddressSummary {
                        tier,
                        derivation_index: d.index,
                        address: d.address,
                        balance_grains,
                        utxo_count,
                    }
                })
                .collect()
        };

        let cold_addresses = build_addr_summaries(VaultTier::ColdReserve, &cold_totals);
        let hot_addresses = build_addr_summaries(VaultTier::HotPayoutPool, &hot_totals);
        let (hot_hourly_outflow_grains, hot_daily_outflow_grains) =
            guard.hot_signer.rolling_outflows(state.epoch_timestamp);

        Ok(VaultReservesSnapshot {
            solvency,
            active_tree_id: state.active_tree_id,
            active_tree_leaf_count,
            active_tree_root,
            cold_addresses,
            hot_addresses,
            cold_utxos,
            hot_utxos,
            hot_hourly_outflow_grains,
            hot_daily_outflow_grains,
        })
    }

    fn build_solvency_snapshot(
        guard: &EngineMutable,
        state: &StoredFederationState,
        utxos: &[VaultUtxoRecord],
        inflight_mined_melt_liabilities_grains: u64,
    ) -> SolvencySnapshot {
        let (confirmed_cold_utxos_grains, confirmed_hot_utxos_grains) = vault_tier_balances(utxos);
        let c = ConservationInputs {
            confirmed_cold_utxos_grains,
            confirmed_hot_utxos_grains,
            total_minted_grains: state.total_minted_grains,
            total_confirmed_melted_grains: state.total_confirmed_melted_grains,
            total_swap_fees_grains: state.total_swap_fees_grains,
            inflight_mined_melt_liabilities_grains,
        };
        SolvencySnapshot {
            confirmed_cold_utxos_grains,
            confirmed_hot_utxos_grains,
            total_minted_grains: state.total_minted_grains,
            total_confirmed_melted_grains: state.total_confirmed_melted_grains,
            total_swap_fees_grains: state.total_swap_fees_grains,
            fee_reserve_grains: state.fee_reserve_grains,
            is_solvent: c.is_solvent(),
            deficit_grains: c.deficit_grains(),
            circuit_breaker_tripped: guard.hot_signer.is_tripped(),
            circuit_breaker_reason: guard.hot_signer.circuit_breaker_reason.clone(),
            fast_confirmations_paused: state.fast_confirmations_paused,
        }
    }

    /// Operator reset after investigating & resolving a circuit-breaker alert.
    pub fn reset_circuit_breaker(&self) -> FedResult<()> {
        let mut guard = self.inner.lock().unwrap();
        guard.hot_signer.reset_circuit_breaker();
        let wtx = self.storage.begin_write()?;
        FedStorage::write_hot_signer_in_wtx(&wtx, &guard.hot_signer)?;
        commit_wtx(wtx)
    }

    /// Operator reset after investigating a double-spend or fast-confirmation L1 reorg alert,
    /// re-enabling configured `fast_confirmations` (H8).
    pub fn reset_fast_confirmations_pause(&self) -> FedResult<()> {
        let _guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        state.fast_confirmations_paused = false;
        let wtx = self.storage.begin_write()?;
        FedStorage::write_fed_state(&wtx, &state)?;
        commit_wtx(wtx)
    }

    // -----------------------------------------------------------------------
    // 3. Storage retention maintenance & BFT log accessors
    // -----------------------------------------------------------------------

    /// Run bounded, `O(expired)` storage retention maintenance pruning across `EPOCHS_TABLE`,
    /// `BFT_LOG_TABLE`, and `SWAP_IDEMPOTENCY_TABLE` using the monotonic BFT consensus clock
    /// (`state.epoch_timestamp`).
    ///
    /// Pass `0` for `bft_log_retention_secs` or `swap_idempotency_retention_secs` to disable
    /// pruning for that table.
    pub fn prune_storage_maintenance(
        &self,
        bft_log_retention_secs: u64,
        bft_log_min_keep_epochs: u64,
        swap_idempotency_retention_secs: u64,
        max_delete_per_table: usize,
    ) -> FedResult<StoragePruneReport> {
        let state = self.load_state()?;
        let replica = self.bft_replica_state()?;
        let now_ts = state.epoch_timestamp;

        let epochs_pruned = {
            let _guard = self.inner.lock().unwrap();
            let wtx = self.storage.begin_write()?;
            let n = FedStorage::prune_superseded_epochs_in_wtx(
                &wtx,
                state.epoch_id,
                usize::from(self.quorum.threshold),
                EPOCHS_TABLE_KEEP_TAIL,
                max_delete_per_table,
            )?;
            if n > 0 {
                commit_wtx(wtx)?;
            }
            n
        };

        let bft_log_pruned = if bft_log_retention_secs > 0 && now_ts > bft_log_retention_secs {
            let cutoff_ts = now_ts - bft_log_retention_secs;
            self.storage.prune_bft_log_older_than(
                replica.current_epoch_seq,
                cutoff_ts,
                bft_log_min_keep_epochs,
                max_delete_per_table,
            )?
        } else {
            0
        };

        let swap_idempotency_pruned =
            if swap_idempotency_retention_secs > 0 && now_ts > swap_idempotency_retention_secs {
                let cutoff_ts = now_ts - swap_idempotency_retention_secs;
                self.storage
                    .prune_swap_idempotency_older_than(cutoff_ts, max_delete_per_table)?
            } else {
                0
            };

        Ok(StoragePruneReport {
            epochs_pruned,
            bft_log_pruned,
            swap_idempotency_pruned,
        })
    }

    /// Return `(epoch_rows, bft_log_rows, swap_idempotency_rows)` currently stored in `redb`.
    pub fn storage_table_counts(&self) -> FedResult<(usize, usize, usize)> {
        Ok((
            self.storage.epoch_count()?,
            self.storage.bft_log_count()?,
            self.storage.swap_idempotency_count()?,
        ))
    }

    /// Return the lowest `epoch_seq` currently retained in `BFT_LOG_TABLE` (`None` if empty).
    pub fn earliest_bft_log_seq(&self) -> FedResult<Option<u64>> {
        self.storage.earliest_bft_log_seq()
    }

    /// Return up to `limit` committed [`BftLogEntry`] records starting at `from_seq` for peer
    /// catch-up synchronization (`GET /internal/v1/bft/log?from_seq=...`).
    pub fn bft_log_from(&self, from_seq: u64, limit: usize) -> FedResult<Vec<BftLogEntry>> {
        self.storage.list_bft_log_from(from_seq, limit)
    }

    /// Return up to `max_entries` committed [`BftLogEntry`] records starting at `from_seq` while
    /// keeping total serialized JSON byte size within `max_bytes` (M5 byte-budget pagination).
    pub fn bft_log_from_budget(
        &self,
        from_seq: u64,
        max_entries: usize,
        max_bytes: usize,
    ) -> FedResult<Vec<BftLogEntry>> {
        self.storage
            .list_bft_log_from_budget(from_seq, max_entries, max_bytes)
    }

    // -----------------------------------------------------------------------
    // 4. Shared internal helpers used across engine submodules
    // -----------------------------------------------------------------------

    pub(super) fn load_state(&self) -> FedResult<StoredFederationState> {
        self.storage
            .load_fed_state()?
            .ok_or_else(|| FedError::Storage("missing federation state".into()))
    }

    /// Monotonic storage write revision for cheap read-cache invalidation in HTTP gateways.
    pub fn storage_write_revision(&self) -> u64 {
        self.storage.write_revision()
    }

    pub(super) fn require_local_guardian_id(&self) -> FedResult<u8> {
        self.quorum
            .local_guardian_id()
            .ok_or_else(|| FedError::Quorum("no local ML-DSA-65 BFT keypair configured".into()))
    }

    pub(super) fn sign_quorum_or_local(
        &self,
        digest: &Hash32,
    ) -> FedResult<Vec<GuardianSignature>> {
        if self.quorum.is_distributed_single_key() {
            Ok(vec![self.quorum.sign_local_digest(digest)?])
        } else {
            self.quorum.sign_quorum_digest(digest)
        }
    }

    /// Enforce `#5` bounded vector length (`<= guardians.len()`) and count distinct valid
    /// guardian IDs verified by `verify_one`.
    pub(super) fn count_distinct_quorum<T, F>(
        &self,
        items: &[T],
        label: &str,
        mut verify_one: F,
    ) -> FedResult<usize>
    where
        F: FnMut(&T) -> Option<u8>,
    {
        if items.len() > self.quorum.guardians.len() {
            return Err(FedError::Quorum(format!(
                "{label} length {} exceeds guardian count {}",
                items.len(),
                self.quorum.guardians.len()
            )));
        }
        let mut seen = BTreeSet::new();
        for item in items {
            if let Some(gid) = verify_one(item) {
                seen.insert(gid);
            }
        }
        Ok(seen.len())
    }

    pub(super) fn estimate_multisig_fee(&self, num_inputs: usize, num_outputs: usize) -> u64 {
        crate::vault::estimate_multisig_tx_fee(
            num_inputs,
            num_outputs,
            self.config.threshold,
            self.config.guardians.len() as u8,
            &self.config.hot_signer_policy,
        )
    }

    /// C2: Verify `addr_hash` is reserved Hot Payout Pool index 0 AND has never been assigned to
    /// any user deposit quote in `FED_DEPOSITS_TABLE`.
    pub(super) fn is_reserved_hot_index0(
        &self,
        guard: &EngineMutable,
        addr_hash: &Hash32,
    ) -> FedResult<bool> {
        Ok(guard
            .vault_keys
            .lookup_by_hash(addr_hash)
            .is_some_and(|d| d.tier == VaultTier::HotPayoutPool && d.index == 0)
            && !self.storage.has_deposit_with_addr_hash(addr_hash)?)
    }

    pub(super) fn trip_and_persist_hot_signer(
        &self,
        guard: &mut EngineMutable,
        reason: String,
    ) -> FedResult<FedError> {
        let err = guard.hot_signer.trip(reason);
        let wtx = self.storage.begin_write()?;
        FedStorage::write_hot_signer_in_wtx(&wtx, &guard.hot_signer)?;
        commit_wtx(wtx)?;
        Ok(err)
    }

    pub(super) fn attest_epoch_for_read(
        &self,
        state: &StoredFederationState,
        tree_id: u32,
        leaf_count: u32,
        anchor_root: Hash32,
    ) -> FedResult<(u64, u64, Vec<GuardianSignature>)> {
        if !self.quorum.is_distributed_single_key() {
            let att = self.make_epoch_attestation(state, tree_id, leaf_count, anchor_root);
            let sigs = self.quorum.attest_epoch(&att)?;
            return Ok((state.epoch_id, state.epoch_timestamp, sigs));
        }

        let min_sigs = self.quorum.threshold as usize;
        if let Some(hdr) = self.storage.load_epoch(state.epoch_id)? {
            if hdr.tree_id == tree_id
                && hdr.leaf_count == leaf_count
                && hdr.anchor_root == anchor_root
                && hdr.guardian_sigs.len() >= min_sigs
            {
                return Ok((hdr.epoch_id, hdr.epoch_timestamp, hdr.guardian_sigs));
            }
        }
        if let Some(hdr) =
            self.storage
                .load_latest_quorum_epoch_for_tree(tree_id, &anchor_root, min_sigs)?
        {
            if hdr.leaf_count == leaf_count {
                return Ok((hdr.epoch_id, hdr.epoch_timestamp, hdr.guardian_sigs));
            }
        }
        let att = self.make_epoch_attestation(state, tree_id, leaf_count, anchor_root);
        Ok((
            state.epoch_id,
            state.epoch_timestamp,
            vec![self.quorum.sign_local_digest(&att.digest())?],
        ))
    }

    pub(super) fn make_epoch_attestation(
        &self,
        state: &StoredFederationState,
        tree_id: u32,
        leaf_count: u32,
        anchor_root: Hash32,
    ) -> EpochAttestation {
        EpochAttestation {
            federation_id: self.federation_id,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            tree_id,
            leaf_count,
            anchor_root,
        }
    }

    pub(super) fn attest_or_use_sigs(
        &self,
        state: &StoredFederationState,
        tree_id: u32,
        leaf_count: u32,
        anchor_root: Hash32,
        provided_sigs: Option<&[GuardianSignature]>,
    ) -> FedResult<Vec<GuardianSignature>> {
        match provided_sigs {
            Some(s) => Ok(s.to_vec()),
            None => {
                let att = self.make_epoch_attestation(state, tree_id, leaf_count, anchor_root);
                self.quorum.attest_epoch(&att)
            }
        }
    }

    pub(super) fn write_epoch_and_prune_in_wtx(
        &self,
        wtx: &redb::WriteTransaction,
        epoch: &StoredEpochHeader,
    ) -> FedResult<()> {
        FedStorage::write_epoch(wtx, epoch)?;
        FedStorage::prune_superseded_epochs_in_wtx(
            wtx,
            epoch.epoch_id,
            usize::from(self.quorum.threshold),
            EPOCHS_TABLE_KEEP_TAIL,
            EPOCHS_INLINE_PRUNE_LIMIT,
        )?;
        Ok(())
    }

    pub(super) fn maybe_rotate_tree_in_wtx(
        &self,
        wtx: &redb::WriteTransaction,
        state: &mut StoredFederationState,
        active_meta: &StoredTreeMeta,
        force: bool,
    ) -> FedResult<Option<u32>> {
        let hit_capacity = active_meta.leaf_count >= TREE_ROTATION_THRESHOLD_LEAVES
            || active_meta.leaf_count >= MAX_TREE_LEAVES;
        let hit_age = self
            .config
            .max_tree_age_epochs
            .map(|max_age| state.epoch_id.saturating_sub(active_meta.created_at_epoch) >= max_age)
            .unwrap_or(false);
        if !force && !hit_capacity && !hit_age {
            return Ok(None);
        }

        // Defer tree retirement while any in-flight melt targets `active_meta.tree_id` so held
        // change/refund commitments (which hash `out_tree_id` inside `cm`) are never stranded.
        if FedStorage::has_inflight_melts_targeting_tree_in_wtx(wtx, active_meta.tree_id)? {
            if force {
                return Err(FedError::Conflict(format!(
                    "cannot rotate active tree {} while in-flight melts target it",
                    active_meta.tree_id
                )));
            }
            return Ok(None);
        }

        let mut retiring = active_meta.clone();
        retiring.state = TreeState::Retired;
        retiring.final_root = Some(retiring.current_root);
        retiring.retired_at_epoch = Some(state.epoch_id);
        retiring.sunset_unix = Some(
            state
                .epoch_timestamp
                .saturating_add(self.config.tree_sunset_secs),
        );
        FedStorage::write_tree_meta(wtx, &retiring)?;

        let next_tree_id = state.active_tree_id.saturating_add(1);
        let next_meta = StoredTreeMeta::new_active(next_tree_id, state.epoch_id);
        FedStorage::write_tree_meta(wtx, &next_meta)?;
        state.active_tree_id = next_tree_id;
        Ok(Some(next_tree_id))
    }

    pub(super) fn required_confirmations_for_new_quote(
        &self,
        state: &StoredFederationState,
        amount_grains: u64,
    ) -> (u64, bool) {
        match (
            self.config.l1_policy.fast_confirmations,
            state.fast_confirmations_paused,
        ) {
            (Some(fast), false)
                if fast > 0 && amount_grains <= self.config.l1_policy.fast_mint_max_grains =>
            {
                (fast, true)
            }
            _ => (self.config.l1_policy.standard_confirmations, false),
        }
    }

    pub(super) fn melt_fee_reserve_for_speed(&self, speed: MeltSpeed) -> u64 {
        match speed {
            MeltSpeed::Batched => self.config.fees.min_melt_fee_reserve_grains,
            MeltSpeed::Immediate => self
                .config
                .fees
                .min_melt_fee_reserve_grains
                .saturating_mul(2),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn new_stored_deposit_quote(
        quote_id: String,
        tier: VaultTier,
        derivation_index: u32,
        address: String,
        addr_hash: Hash32,
        requested_amount_grains: u64,
        required_confirmations: u64,
        used_fast_confirmations: bool,
        created_unix: u64,
        expiry_unix: u64,
        monitor_until_unix: u64,
        claim_pubkey: Option<[u8; scruple_cash_core::PK_LEN]>,
        guardian_sigs: Vec<GuardianSignature>,
    ) -> StoredDepositQuote {
        StoredDepositQuote {
            quote_id,
            tier,
            derivation_index,
            address,
            addr_hash,
            requested_amount_grains,
            credited_grains: 0,
            confirmations: 0,
            required_confirmations,
            state: MintQuoteState::Unpaid,
            created_unix,
            expiry_unix,
            monitor_until_unix,
            l1_txid: None,
            used_fast_confirmations,
            fast_reorg_absorbed: false,
            issued_request_hash: None,
            issued_response: None,
            claim_pubkey,
            guardian_sigs,
            credited_l1_txids: Vec::new(),
            additional_quote_ids: Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn new_stored_melt_record(
        &self,
        quote_id: String,
        recipient_address: String,
        recipient_addr_version: u8,
        recipient_addr_hash: Hash32,
        payout_amount_grains: u64,
        fee_reserve_grains: u64,
        speed: MeltSpeed,
        created_epoch_ts: u64,
        expiry_unix: u64,
        state: &StoredFederationState,
    ) -> StoredMeltRecord {
        StoredMeltRecord {
            quote_id,
            request_id: None,
            recipient_address,
            recipient_addr_version,
            recipient_addr_hash,
            payout_amount_grains,
            fee_reserve_grains,
            speed,
            state: MeltState::Unpaid,
            created_epoch_ts,
            expiry_unix,
            in_tree_id: None,
            out_tree_id: None,
            nullifiers: Vec::new(),
            pending_out_commitments: Vec::new(),
            pending_hints: Vec::new(),
            fee_grains: 0,
            bind_digest: [0u8; 32],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            batch_id: None,
            l1_txid: None,
            confirmations: 0,
            required_confirmations: self.config.l1_policy.standard_confirmations,
            rbf_count: 0,
            change_leaf_indices: Vec::new(),
            refund_leaf_index: None,
            claimed_htlc_preimages: Vec::new(),
            last_epoch_id: state.epoch_id,
            last_epoch_timestamp: state.epoch_timestamp,
            guardian_sigs: Vec::new(),
        }
    }

    /// Authoritatively reconstruct all active UTXO reservations from persisted melt batches
    /// (`Broadcasting | Broadcast | Invalidating`) and active vault transfers
    /// (`PendingExport | Broadcasting | Broadcast`) so an L1 reorg can NEVER drop a reservation
    /// after a confirming spend briefly removes an outpoint from `VAULT_UTXOS_TABLE` (C5).
    pub(super) fn active_utxo_reservations(&self) -> FedResult<BTreeMap<OutPoint, String>> {
        self.active_utxo_reservations_excluding(None)
    }

    pub(super) fn active_utxo_reservations_excluding(
        &self,
        exclude_batch_id: Option<&str>,
    ) -> FedResult<BTreeMap<OutPoint, String>> {
        let batches = self.storage.list_melt_batches()?;
        let transfers = self.storage.list_vault_transfers()?;
        Ok(Self::active_utxo_reservations_from(
            &batches,
            &transfers,
            exclude_batch_id,
        ))
    }

    pub(super) fn active_utxo_reservations_from(
        batches: &[StoredMeltBatch],
        transfers: &[StoredVaultTransfer],
        exclude_batch_id: Option<&str>,
    ) -> BTreeMap<OutPoint, String> {
        let mut reserved = BTreeMap::new();
        for batch in batches {
            if exclude_batch_id == Some(batch.batch_id.as_str()) {
                continue;
            }
            if is_active_batch_state(batch.state) {
                for inp in &batch.spent_inputs {
                    reserved
                        .entry(inp.outpoint)
                        .or_insert_with(|| batch.batch_id.clone());
                }
                for op in &batch.invalidation_reserved_outpoints {
                    reserved
                        .entry(*op)
                        .or_insert_with(|| batch.batch_id.clone());
                }
            }
        }
        for vt in transfers {
            if matches!(
                vt.state,
                VaultTransferState::PendingExport
                    | VaultTransferState::Broadcasting
                    | VaultTransferState::Broadcast
            ) {
                for op in &vt.reserved_outpoints {
                    reserved
                        .entry(*op)
                        .or_insert_with(|| vt.transfer_id.clone());
                }
            }
        }
        reserved
    }

    /// Collect all federation-originated L1 transaction IDs (melt batches, RBF replacements,
    /// anti-zombie sweeps, and optionally vault transfers) so vault change/sweep/refill outputs
    /// can NEVER be mis-credited as external user deposits (C2).
    pub(super) fn federation_originated_txids(
        &self,
        include_vault_transfers: bool,
    ) -> FedResult<BTreeSet<Hash32>> {
        let mut txids = BTreeSet::new();
        for batch in self.storage.list_melt_batches()? {
            txids.insert(batch.l1_txid);
            if let Some(rbf) = batch.pending_rbf_txid {
                txids.insert(rbf);
            }
            if let Some(inv) = batch.invalidation_txid {
                txids.insert(inv);
            }
        }
        if include_vault_transfers {
            for vt in self.storage.list_vault_transfers()? {
                if let Some(txid) = vt.l1_txid {
                    txids.insert(txid);
                }
            }
        }
        Ok(txids)
    }

    /// Snapshot confirmed active melt batch txids (`status == "confirmed" && confirmations >= 1`)
    /// by querying THIS guardian's local L1 RPC WITHOUT holding `self.inner.lock()` (#7).
    pub(super) fn snapshot_confirmed_batch_txids_from_batches(
        &self,
        batches: &[StoredMeltBatch],
    ) -> BTreeSet<Hash32> {
        let mut candidate_txids = BTreeSet::new();
        for batch in batches {
            if !is_active_batch_state(batch.state) || batch.spent_inputs.is_empty() {
                continue;
            }
            candidate_txids.insert(batch.l1_txid);
            if let Some(rbf_txid) = batch.pending_rbf_txid {
                candidate_txids.insert(rbf_txid);
            }
        }
        let mut confirmed = BTreeSet::new();
        for txid in candidate_txids {
            if let Ok(Some(info)) = self.rpc.get_tx(&txid) {
                if info.status == "confirmed" && info.confirmations >= 1 {
                    confirmed.insert(txid);
                }
            }
        }
        confirmed
    }

    /// Compute total eCash liabilities (`payout + fee_reserve + fee`) for active unfinalized melt
    /// batches (`Broadcasting | Broadcast | Invalidating`) whose L1 tx is in `confirmed_txids`
    /// (verified off-lock via local L1 RPC), whose spent inputs are already absent from `utxos`,
    /// and whose melts' nullifiers are locked in `PENDING_NULLIFIERS_TABLE` (H2, #7 lock-free RPC).
    pub(super) fn inflight_mined_melt_liabilities_from(
        &self,
        batches: &[StoredMeltBatch],
        utxos: &[VaultUtxoRecord],
        confirmed_txids: &BTreeSet<Hash32>,
    ) -> FedResult<u64> {
        let live_outpoints: BTreeSet<OutPoint> = utxos.iter().map(|u| u.outpoint).collect();
        let mut total_liabilities = 0u64;

        for batch in batches {
            if !is_active_batch_state(batch.state) || batch.spent_inputs.is_empty() {
                continue;
            }
            // Only credit inflight mined melt liabilities if ALL of the batch's spent inputs have
            // already dropped out of `utxos` (prevents double-counting input UTXO + liability).
            if batch
                .spent_inputs
                .iter()
                .any(|inp| live_outpoints.contains(&inp.outpoint))
            {
                continue;
            }

            let tx_confirmed_on_l1 = confirmed_txids.contains(&batch.l1_txid)
                || batch
                    .pending_rbf_txid
                    .is_some_and(|rbf_txid| confirmed_txids.contains(&rbf_txid));
            if !tx_confirmed_on_l1 {
                continue;
            }

            // Sum `payout + fee_reserve + fee` ONLY if EVERY melt in the batch still has all of
            // its nullifiers locked in `PENDING_NULLIFIERS_TABLE`.
            let mut batch_liability = 0u64;
            let mut all_locked = !batch.quote_ids.is_empty();
            for qid in &batch.quote_ids {
                let Some(m) = self.storage.load_melt(qid)? else {
                    all_locked = false;
                    break;
                };
                if m.batch_id.as_deref() != Some(batch.batch_id.as_str())
                    || matches!(m.state, MeltState::Confirmed | MeltState::Refunded)
                {
                    all_locked = false;
                    break;
                }
                let Some(in_tree) = m.in_tree_id else {
                    all_locked = false;
                    break;
                };
                if !self.storage.all_nullifiers_pending_for_quote(
                    in_tree,
                    &m.nullifiers,
                    &m.quote_id,
                )? {
                    all_locked = false;
                    break;
                }
                batch_liability = batch_liability
                    .saturating_add(m.payout_amount_grains)
                    .saturating_add(m.fee_reserve_grains)
                    .saturating_add(m.fee_grains);
            }
            if all_locked {
                total_liabilities = total_liabilities.saturating_add(batch_liability);
            }
        }

        Ok(total_liabilities)
    }

    /// Compute global conservation inputs WITHOUT holding `self.inner.lock()` across any
    /// synchronous L1 RPC calls (`rpc.get_tx`, `rpc.utxos`) (#7).
    pub(super) fn compute_conservation_inputs_off_lock(&self) -> FedResult<ConservationInputs> {
        let (state, cached, tracked, batches) = {
            let guard = self.inner.lock().unwrap();
            let state = self.load_state()?;
            let cached = self.storage.list_vault_utxos()?;
            let tracked = guard.vault_keys.tracked_addr_hashes(None);
            let batches = self.storage.list_melt_batches()?;
            (state, cached, tracked, batches)
        };
        let confirmed_txids = self.snapshot_confirmed_batch_txids_from_batches(&batches);

        let compute = |utxos: &[VaultUtxoRecord]| -> FedResult<ConservationInputs> {
            let (confirmed_cold_utxos_grains, confirmed_hot_utxos_grains) =
                vault_tier_balances(utxos);
            let inflight_mined_melt_liabilities_grains =
                self.inflight_mined_melt_liabilities_from(&batches, utxos, &confirmed_txids)?;
            Ok(ConservationInputs {
                confirmed_cold_utxos_grains,
                confirmed_hot_utxos_grains,
                total_minted_grains: state.total_minted_grains,
                total_confirmed_melted_grains: state.total_confirmed_melted_grains,
                total_swap_fees_grains: state.total_swap_fees_grains,
                inflight_mined_melt_liabilities_grains,
            })
        };

        let c = compute(&cached)?;
        if c.is_solvent() {
            return Ok(c);
        }

        // If cached VAULT_UTXOS_TABLE appears behind (e.g., newly confirmed deposit not yet synced),
        // cross-check directly against THIS guardian's local Scruple L1 full node OFF-LOCK.
        if let Ok(live) = self.fetch_batched_utxos(&tracked) {
            let live_recs: Vec<VaultUtxoRecord> = {
                let guard = self.inner.lock().unwrap();
                live.into_iter()
                    .filter_map(|su| {
                        guard
                            .vault_keys
                            .lookup_by_hash(&su.utxo.output.addr_hash)
                            .map(|d| VaultUtxoRecord {
                                tier: d.tier,
                                derivation_index: d.index,
                                outpoint: su.outpoint,
                                utxo: su.utxo,
                                mature: su.mature,
                                reserved_by_batch: None,
                            })
                    })
                    .collect()
            };
            return compute(&live_recs);
        }
        Ok(c)
    }

    /// Returns `true` when `u` is a Hot/Cold vault UTXO at a deposit derivation index (`>= 1`)
    /// whose address belongs to `deposit_addrs` and whose outpoint has NOT yet been credited.
    /// Prevents spending uncredited user deposit UTXOs in melt or anti-zombie sweep batches
    /// before `ConfirmDeposit` commits, using a precomputed `BTreeSet` for O(log D) lookups.
    pub(super) fn is_uncredited_deposit_utxo(
        &self,
        deposit_addrs: &BTreeSet<Hash32>,
        u: &VaultUtxoRecord,
    ) -> FedResult<bool> {
        self.is_uncredited_deposit_outpoint(
            deposit_addrs,
            u.derivation_index,
            &u.utxo.output.addr_hash,
            &u.utxo.txid,
            u.outpoint.out_index,
        )
    }

    pub(super) fn is_uncredited_deposit_outpoint(
        &self,
        deposit_addrs: &BTreeSet<Hash32>,
        derivation_index: u32,
        addr_hash: &Hash32,
        txid: &Hash32,
        out_index: u32,
    ) -> FedResult<bool> {
        if derivation_index == 0 || !deposit_addrs.contains(addr_hash) {
            return Ok(false);
        }
        Ok(self
            .storage
            .is_deposit_outpoint_credited(txid, out_index)?
            .is_none())
    }

    /// Collect mature, unreserved, non-uncredited-deposit Hot Pool UTXOs sorted canonically by
    /// `OutPoint` (optionally excluding `exclude_op`).
    pub(super) fn write_melt_batch_and_commit(&self, batch: &StoredMeltBatch) -> FedResult<()> {
        let wtx = self.storage.begin_write()?;
        FedStorage::write_melt_batch_in_wtx(&wtx, batch)?;
        commit_wtx(wtx)
    }

    pub(super) fn reserve_utxo_outpoints_in_wtx(
        &self,
        wtx: &redb::WriteTransaction,
        outpoints: &BTreeSet<OutPoint>,
        owner: &str,
    ) -> FedResult<()> {
        if outpoints.is_empty() {
            return Ok(());
        }
        for mut rec in self.storage.list_vault_utxos()? {
            if outpoints.contains(&rec.outpoint) {
                rec.reserved_by_batch = Some(owner.to_string());
                FedStorage::write_vault_utxo_in_wtx(wtx, &rec)?;
            }
        }
        Ok(())
    }

    pub(super) fn list_spendable_hot_utxos(
        &self,
        all_utxos: &[VaultUtxoRecord],
        active_res: &BTreeMap<OutPoint, String>,
        deposit_addrs: &BTreeSet<Hash32>,
        exclude_op: Option<OutPoint>,
    ) -> FedResult<Vec<VaultUtxoRecord>> {
        let mut avail = Vec::new();
        for u in all_utxos {
            if u.tier == VaultTier::HotPayoutPool
                && u.mature
                && u.reserved_by_batch.is_none()
                && !active_res.contains_key(&u.outpoint)
                && exclude_op != Some(u.outpoint)
                && !self.is_uncredited_deposit_utxo(deposit_addrs, u)?
            {
                avail.push(u.clone());
            }
        }
        avail.sort_by_key(|u| u.outpoint);
        Ok(avail)
    }
}

pub(super) fn commit_wtx(wtx: redb::WriteTransaction) -> FedResult<()> {
    wtx.commit().map_err(|e| FedError::Storage(e.to_string()))
}

pub(super) fn active_tree_snapshot_in_wtx(
    wtx: &redb::WriteTransaction,
    tree_id: u32,
) -> FedResult<(u32, u32, Hash32)> {
    let tm = FedStorage::load_tree_meta_in_wtx(wtx, tree_id)?
        .ok_or_else(|| FedError::Storage(format!("missing tree meta {tree_id}")))?;
    Ok((
        tree_id,
        tm.leaf_count,
        tm.final_root.unwrap_or(tm.current_root),
    ))
}

pub(super) fn is_active_batch_state(state: MeltBatchState) -> bool {
    matches!(
        state,
        MeltBatchState::Broadcasting | MeltBatchState::Broadcast | MeltBatchState::Invalidating
    )
}

pub(super) fn vault_tier_balances(utxos: &[VaultUtxoRecord]) -> (u64, u64) {
    let mut cold = 0u64;
    let mut hot = 0u64;
    for u in utxos {
        match u.tier {
            VaultTier::ColdReserve => cold = cold.saturating_add(u.utxo.output.amount),
            VaultTier::HotPayoutPool => hot = hot.saturating_add(u.utxo.output.amount),
        }
    }
    (cold, hot)
}

pub(super) fn write_indexed_hints_in_wtx(
    wtx: &redb::WriteTransaction,
    tree_id: u32,
    leaf_indices: &[u32],
    hints: &[RecoveryHintEnvelope],
) -> FedResult<()> {
    if !hints.is_empty() && !leaf_indices.is_empty() {
        let pairs: Vec<(u32, RecoveryHintEnvelope)> = leaf_indices
            .iter()
            .zip(hints.iter())
            .map(|(&idx, h)| (idx, h.clone()))
            .collect();
        FedStorage::write_recovery_hints_in_wtx(wtx, tree_id, &pairs)?;
    }
    Ok(())
}
