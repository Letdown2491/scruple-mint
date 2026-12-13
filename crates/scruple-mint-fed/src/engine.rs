//! High-level `FederationEngine` implementing the full SIP-0002 v1.1 BFT federation state machine,
//! ACID `redb` persistence, Hot/Cold `xsl2:` vault custody, confirmation-gated atomic melt payouts,
//! 30-day late-deposit monitoring, 75% Merkle tree rotation & sunset pruning, and ML-DSA-65 quorum
//! attestations across Scruple `Mainnet`, `Testnet`, and `Devnet`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde::{Deserialize, Serialize};

use scruple_cash_core::{
    blake3_domain, compute_commitment, compute_federation_id, compute_melt_bind_digest_with_refund,
    compute_mint_quote_attestation_digest, compute_spend_digest, compute_swap_bind_digest,
    format_address_bech32m, parse_bech32m_for_network, validate_and_compute_mint_commitments,
    validate_federation_quorum, validate_non_negative_amount, CheckStateRequest,
    CheckStateResponse, CustodyConfig, CustodyMode, FederationInfo, FederationStatus, FeePolicy,
    GuardianDescriptor, GuardianSignature, Hash32, L1Policy, MeltQuote, MeltQuoteRequest,
    MeltRequest, MeltResponse, MeltSpeed, MeltState, MerklePathResponse, MerkleRootResponse,
    MerkleSubtreeResponse, MintLimits, MintQuote, MintQuoteRequest, MintQuoteState, MintRequest,
    MintResponse, Network, RestoreRequest, RestoreResponse, SwapRequest, SwapResponse, TreeState,
    TreesInfo, ADDR_VERSION_MULTISIG_SQISIGN_L1, BEARER_LOCK_HASH, DUST_FLOOR,
    MAX_CHECKSTATE_BATCH, MAX_NOTE_AMOUNT_EXCLUSIVE, MAX_RESTORE_BATCH, MAX_STARK_PROOF_BYTES,
    MAX_SWAP_INPUTS, MAX_SWAP_OUTPUTS, MAX_TREE_LEAVES, MIN_SWAP_INPUTS, SUITE_PQ_STARK_BLAKE3,
    TREE_ROTATION_THRESHOLD_LEAVES,
};

use crate::bft::{
    ConsensusClock, EpochAttestation, GuardianQuorum, ScrupleCashZkVerifier, StarkVerifier,
    SwapMeltStatement, DEFAULT_MAX_CLOCK_STEP_SECS,
};
use crate::distributed::{
    clock_sample_digest, compute_epoch_chain_hash, BftAction, BftActionOutcome, BftLogEntry,
    BftProposal, BftReplicaState, CommitQc, CommitVote, DepositObservation,
    FastConfReorgObservation, GovernanceActionKind, GovernanceCert, MeltPartialSig, PreCommitQc,
    PreCommitVote, PrepareQc, PrepareVote, SupplementalQuoteSig, TxConfirmObservation,
    ViewChangeMsg,
};
use crate::error::{FedError, FedResult};
use crate::l1_tx::{MultisigDescriptor, OutPoint, Output, PartialInput, Transaction, Utxo};
use crate::rpc_client::ScrupleL1Rpc;
use crate::storage::{
    FedStorage, MeltBatchState, PrunedTreeSnapshot, StoragePruneReport, StoredDepositQuote,
    StoredEpochHeader, StoredFederationState, StoredMeltBatch, StoredMeltIdempotency,
    StoredMeltRecord, StoredSwapIdempotency, StoredTreeMeta, StoredVaultTransfer,
    VaultTransferKind, VaultTransferState, EPOCHS_INLINE_PRUNE_LIMIT, EPOCHS_TABLE_KEEP_TAIL,
};
use crate::vault::{
    export_cold_to_hot_refill, ApprovedMeltPayout, ColdRefillExport, ConservationInputs,
    HotSignerPolicy, IsolatedHotSigner, VaultKeyManager, VaultTier, VaultUtxoRecord,
    MAX_MELTS_PER_BATCH,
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

/// Default maximum number of signed `DepositObservation`s returned per poll (bounds CPU + payload).
pub const DEFAULT_MAX_DEPOSIT_OBS_PER_POLL: usize = 32;

/// Number of address hashes batched per `utxos` L1 JSON-RPC call.
const UTXOS_BATCH_CHUNK: usize = 256;

/// Number of address hashes batched per `address_history` L1 JSON-RPC call.
const ADDRESS_HISTORY_BATCH_CHUNK: usize = 32;

/// Page size per batched `address_history` L1 JSON-RPC call.
const ADDRESS_HISTORY_PAGE_LIMIT: usize = 256;

/// Maximum number of `<= max_mint_grains` quotes a single oversized L1 deposit may auto-split
/// into atomically inside one `ConfirmDeposit` epoch (bounds `CommitQc` ML-DSA-65 signature
/// payload well below the 2 MiB peer catch-up log budget).
pub const MAX_DEPOSIT_SPLIT_CHUNKS: usize = 16;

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

struct EngineMutable {
    vault_keys: VaultKeyManager,
    hot_signer: IsolatedHotSigner,
    clock: ConsensusClock,
}

/// Thread-safe SIP-0002 v1.1 Federation Engine ready for direct exposure by `scruple-mint-api`.
pub struct FederationEngine<R: ScrupleL1Rpc, V: StarkVerifier = ScrupleCashZkVerifier> {
    config: FederationConfig,
    federation_id: Hash32,
    quorum: GuardianQuorum,
    storage: FedStorage,
    rpc: R,
    verifier: V,
    inner: Mutex<EngineMutable>,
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
                let signer = storage
                    .load_hot_signer()?
                    .unwrap_or_else(|| IsolatedHotSigner::new(config.hot_signer_policy.clone()));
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
                wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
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

    /// Verify that a [`MintQuote`] carries `>= M` distinct valid ML-DSA-65 guardian signatures
    /// over [`compute_mint_quote_attestation_digest`] (C7, #5 bounded sig vector).
    pub fn verify_mint_quote_sigs(&self, quote: &MintQuote) -> FedResult<()> {
        if quote.guardian_sigs.len() > self.quorum.guardians.len() {
            return Err(FedError::Quorum(format!(
                "MintQuote {} guardian_sigs length {} exceeds guardian count {}",
                quote.quote_id,
                quote.guardian_sigs.len(),
                self.quorum.guardians.len()
            )));
        }
        let digest = compute_mint_quote_attestation_digest(
            &self.federation_id,
            &quote.quote_id,
            &quote.address,
            quote.amount_grains,
            quote.expiry_unix,
        );
        let mut seen = BTreeSet::new();
        for gs in &quote.guardian_sigs {
            if !seen.contains(&gs.guardian_id)
                && self
                    .quorum
                    .verify_single_sig(gs.guardian_id, &digest, &gs.signature)
                    .is_ok()
            {
                seen.insert(gs.guardian_id);
            }
        }
        if seen.len() < self.quorum.threshold as usize {
            return Err(FedError::Quorum(format!(
                "MintQuote {} has {} valid ML-DSA-65 sigs, need >= {}",
                quote.quote_id,
                seen.len(),
                self.quorum.threshold
            )));
        }
        Ok(())
    }

    /// Authoritatively reconstruct all active UTXO reservations from persisted melt batches
    /// (`Broadcasting | Broadcast | Invalidating`) and active vault transfers
    /// (`PendingExport | Broadcasting | Broadcast`) so an L1 reorg can NEVER drop a reservation
    /// after a confirming spend briefly removes an outpoint from `VAULT_UTXOS_TABLE` (C5).
    fn active_utxo_reservations(&self) -> FedResult<BTreeMap<OutPoint, String>> {
        self.active_utxo_reservations_excluding(None)
    }

    fn active_utxo_reservations_excluding(
        &self,
        exclude_batch_id: Option<&str>,
    ) -> FedResult<BTreeMap<OutPoint, String>> {
        let mut reserved = BTreeMap::new();
        for batch in self.storage.list_melt_batches()? {
            if exclude_batch_id == Some(batch.batch_id.as_str()) {
                continue;
            }
            if matches!(
                batch.state,
                MeltBatchState::Broadcasting
                    | MeltBatchState::Broadcast
                    | MeltBatchState::Invalidating
            ) {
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
        for vt in self.storage.list_vault_transfers()? {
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
        Ok(reserved)
    }

    /// Collect all federation-originated L1 transaction IDs (melt batches, RBF replacements,
    /// anti-zombie sweeps, and optionally vault transfers) so vault change/sweep/refill outputs
    /// can NEVER be mis-credited as external user deposits (C2).
    fn federation_originated_txids(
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
    fn snapshot_confirmed_batch_txids_off_lock(&self) -> FedResult<BTreeSet<Hash32>> {
        let batches = self.storage.list_melt_batches()?;
        let mut candidate_txids = BTreeSet::new();
        for batch in batches {
            if !matches!(
                batch.state,
                MeltBatchState::Broadcasting
                    | MeltBatchState::Broadcast
                    | MeltBatchState::Invalidating
            ) || batch.spent_inputs.is_empty()
            {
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
        Ok(confirmed)
    }

    /// Compute total eCash liabilities (`payout + fee_reserve + fee`) for active unfinalized melt
    /// batches (`Broadcasting | Broadcast | Invalidating`) whose L1 tx is in `confirmed_txids`
    /// (verified off-lock via local L1 RPC), whose spent inputs are already absent from `utxos`,
    /// and whose melts' nullifiers are locked in `PENDING_NULLIFIERS_TABLE` (H2, #7 lock-free RPC).
    fn inflight_mined_melt_liabilities_with_confirmed(
        &self,
        utxos: &[VaultUtxoRecord],
        confirmed_txids: &BTreeSet<Hash32>,
    ) -> FedResult<u64> {
        let batches = self.storage.list_melt_batches()?;
        let live_outpoints: BTreeSet<OutPoint> = utxos.iter().map(|u| u.outpoint).collect();
        let mut total_liabilities = 0u64;

        for batch in batches {
            if !matches!(
                batch.state,
                MeltBatchState::Broadcasting
                    | MeltBatchState::Broadcast
                    | MeltBatchState::Invalidating
            ) {
                continue;
            }
            if batch.spent_inputs.is_empty() {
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

    fn attest_epoch_for_read(
        &self,
        state: &StoredFederationState,
        tree_id: u32,
        leaf_count: u32,
        anchor_root: Hash32,
    ) -> FedResult<(u64, u64, Vec<GuardianSignature>)> {
        if !self.quorum.is_distributed_single_key() {
            let att = EpochAttestation {
                federation_id: self.federation_id,
                epoch_id: state.epoch_id,
                epoch_timestamp: state.epoch_timestamp,
                tree_id,
                leaf_count,
                anchor_root,
            };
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
        let att = EpochAttestation {
            federation_id: self.federation_id,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            tree_id,
            leaf_count,
            anchor_root,
        };
        Ok((
            state.epoch_id,
            state.epoch_timestamp,
            vec![self.quorum.sign_local_digest(&att.digest())?],
        ))
    }

    fn load_state(&self) -> FedResult<StoredFederationState> {
        self.storage
            .load_fed_state()?
            .ok_or_else(|| FedError::Storage("missing federation state".into()))
    }

    // -----------------------------------------------------------------------
    // 1. Discovery & Merkle state endpoints (§6.1)
    // -----------------------------------------------------------------------

    /// `GET /v1/info`
    pub fn info(&self) -> FedResult<FederationInfo> {
        let state = self.load_state()?;
        let trees = self.storage.list_all_tree_metas()?;
        let retired_trees = trees
            .iter()
            .filter_map(StoredTreeMeta::to_retired_info)
            .collect();

        let guard = self.inner.lock().unwrap();
        let cold_vault_addrs = guard.vault_keys.tracked_addresses(VaultTier::ColdReserve);
        let hot_pool_addrs = guard.vault_keys.tracked_addresses(VaultTier::HotPayoutPool);
        drop(guard);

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

    // -----------------------------------------------------------------------
    // 2. Minting endpoints (§6.2)
    // -----------------------------------------------------------------------

    /// `POST /v1/mint/quote/xsl`
    pub fn create_mint_quote(&self, req: MintQuoteRequest) -> FedResult<MintQuote> {
        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        if state.status == FederationStatus::Migrating {
            return Err(FedError::FederationMigrating);
        }
        if req.amount_grains < self.config.limits.min_mint_grains
            || req.amount_grains > self.config.limits.max_mint_grains
        {
            return Err(FedError::InvalidRequest(format!(
                "mint amount {} outside bounds {}..={}",
                req.amount_grains,
                self.config.limits.min_mint_grains,
                self.config.limits.max_mint_grains
            )));
        }

        if self.config.max_active_unpaid_mint_quotes > 0 {
            let active_unpaid = self
                .storage
                .count_active_unpaid_deposits(state.epoch_timestamp)?;
            if active_unpaid >= self.config.max_active_unpaid_mint_quotes {
                return Err(FedError::PolicyViolation(format!(
                    "active unpaid mint quote cap reached ({active_unpaid}/{})",
                    self.config.max_active_unpaid_mint_quotes
                )));
            }
        }

        let utxos = self.storage.list_vault_utxos()?;
        let hot_balance: u64 = utxos
            .iter()
            .filter(|u| u.tier == VaultTier::HotPayoutPool)
            .map(|u| u.utxo.output.amount)
            .sum();

        let tier = guard.vault_keys.select_deposit_tier(
            hot_balance,
            req.amount_grains,
            &self.config.hot_signer_policy,
            state.next_cold_index.max(1),
        )?;
        let deriv_index = match tier {
            VaultTier::ColdReserve => {
                let idx = state.next_cold_index.max(1);
                state.next_cold_index = idx.saturating_add(1);
                idx
            }
            VaultTier::HotPayoutPool => {
                let idx = state.next_hot_index.max(1);
                state.next_hot_index = idx.saturating_add(1);
                idx
            }
        };
        let derived = guard.vault_keys.derive_address(tier, deriv_index)?;
        if self
            .storage
            .has_deposit_with_addr_hash(&derived.addr_hash)?
        {
            return Err(FedError::Conflict(format!(
                "vault address {} at ({tier:?}, {deriv_index}) already assigned to a deposit quote",
                derived.address
            )));
        }
        let seq = state.next_quote_seq;
        state.next_quote_seq += 1;
        let quote_id = format!("mq_{seq:016x}");

        let now = state.epoch_timestamp;
        let expiry_unix = now.saturating_add(self.config.mint_quote_ttl_secs);
        let monitor_until_unix =
            expiry_unix.saturating_add(self.config.l1_policy.late_deposit_monitor_secs);

        let (required_confirmations, used_fast) = match (
            self.config.l1_policy.fast_confirmations,
            state.fast_confirmations_paused,
        ) {
            (Some(fast), false)
                if fast > 0 && req.amount_grains <= self.config.l1_policy.fast_mint_max_grains =>
            {
                (fast, true)
            }
            _ => (self.config.l1_policy.standard_confirmations, false),
        };

        let mq_digest = compute_mint_quote_attestation_digest(
            &self.federation_id,
            &quote_id,
            &derived.address,
            req.amount_grains,
            expiry_unix,
        );
        let guardian_sigs = if self.quorum.is_distributed_single_key() {
            vec![self.quorum.sign_local_digest(&mq_digest)?]
        } else {
            self.quorum.sign_quorum_digest(&mq_digest)?
        };

        let stored = StoredDepositQuote {
            quote_id,
            tier,
            derivation_index: deriv_index,
            address: derived.address,
            addr_hash: derived.addr_hash,
            requested_amount_grains: req.amount_grains,
            credited_grains: 0,
            confirmations: 0,
            required_confirmations,
            state: MintQuoteState::Unpaid,
            created_unix: now,
            expiry_unix,
            monitor_until_unix,
            l1_txid: None,
            used_fast_confirmations: used_fast,
            fast_reorg_absorbed: false,
            issued_request_hash: None,
            issued_response: None,
            guardian_sigs,
            credited_l1_txids: Vec::new(),
            additional_quote_ids: Vec::new(),
        };

        let wtx = self.storage.begin_write()?;
        FedStorage::write_deposit_in_wtx(&wtx, &stored)?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        Ok(stored.to_public())
    }

    /// `GET /v1/mint/quote/xsl/{quote_id}`
    pub fn get_mint_quote(&self, quote_id: &str) -> FedResult<MintQuote> {
        let q = self
            .storage
            .load_deposit(quote_id)?
            .ok_or_else(|| FedError::NotFound(format!("mint quote {quote_id}")))?;
        Ok(q.to_public())
    }

    /// `POST /v1/mint/xsl` (Zero STARK required; federation computes commitments directly;
    /// idempotent on identical retry after `ISSUED`).
    pub fn mint(&self, req: MintRequest) -> FedResult<MintResponse> {
        let _guard = self.inner.lock().unwrap();
        let mut quote = self
            .storage
            .load_deposit(&req.quote_id)?
            .ok_or_else(|| FedError::NotFound(format!("mint quote {}", req.quote_id)))?;

        let req_hash = hash_mint_request(&req);
        if quote.state == MintQuoteState::Issued {
            if quote.issued_request_hash == Some(req_hash) {
                if let Some(resp) = quote.issued_response {
                    return Ok(resp);
                }
            }
            return Err(FedError::Conflict(format!(
                "mint quote {} already issued with different outputs",
                req.quote_id
            )));
        }
        if quote.state != MintQuoteState::Paid {
            return Err(FedError::QuoteNotPaid(quote.state));
        }

        let mut state = self.load_state()?;
        if req.tree_id != state.active_tree_id {
            return Err(FedError::InvalidRequest(format!(
                "mint tree_id {} != active_tree_id {}",
                req.tree_id, state.active_tree_id
            )));
        }

        // Normative validation: non-empty, 1 <= amount < 2^62, distinct note_ids, exact sum.
        let commitments = validate_and_compute_mint_commitments(
            &self.federation_id,
            req.tree_id,
            quote.credited_grains,
            &req.outputs,
        )?;

        let wtx = self.storage.begin_write()?;
        let (leaf_indices, tree_meta) =
            FedStorage::append_commitments_in_wtx(&wtx, req.tree_id, &commitments)?;

        let hints_to_store: Vec<(u32, _)> = leaf_indices
            .iter()
            .zip(req.outputs.iter())
            .filter_map(|(&idx, out)| out.recovery_hint.clone().map(|h| (idx, h)))
            .collect();
        if !hints_to_store.is_empty() {
            FedStorage::write_recovery_hints_in_wtx(&wtx, req.tree_id, &hints_to_store)?;
        }

        state.epoch_id += 1;
        state.total_minted_grains = state
            .total_minted_grains
            .checked_add(quote.credited_grains)
            .ok_or_else(|| FedError::Storage("total_minted_grains overflow".into()))?;

        let att = EpochAttestation {
            federation_id: self.federation_id,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            tree_id: req.tree_id,
            leaf_count: tree_meta.leaf_count,
            anchor_root: tree_meta.current_root,
        };
        let guardian_sigs = self.quorum.attest_epoch(&att)?;
        let resp = MintResponse {
            quote_id: req.quote_id.clone(),
            tree_id: req.tree_id,
            leaf_indices,
            new_root: tree_meta.current_root,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            guardian_sigs: guardian_sigs.clone(),
        };

        quote.state = MintQuoteState::Issued;
        quote.issued_request_hash = Some(req_hash);
        quote.issued_response = Some(resp.clone());

        FedStorage::write_deposit_in_wtx(&wtx, &quote)?;
        FedStorage::write_epoch(
            &wtx,
            &StoredEpochHeader {
                epoch_id: state.epoch_id,
                epoch_timestamp: state.epoch_timestamp,
                active_tree_id: state.active_tree_id,
                tree_id: req.tree_id,
                leaf_count: tree_meta.leaf_count,
                anchor_root: tree_meta.current_root,
                guardian_sigs,
            },
        )?;
        FedStorage::prune_superseded_epochs_in_wtx(
            &wtx,
            state.epoch_id,
            usize::from(self.quorum.threshold),
            EPOCHS_TABLE_KEEP_TAIL,
            EPOCHS_INLINE_PRUNE_LIMIT,
        )?;

        self.maybe_rotate_tree_in_wtx(&wtx, &mut state, &tree_meta, false)?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        Ok(resp)
    }

    // -----------------------------------------------------------------------
    // 3. Swapping / Spending endpoint (§6.3, confidential & cross-tree)
    // -----------------------------------------------------------------------

    /// Fast idempotency lookup for `POST /v1/mint/xsl` allowing API gateways (`scruple-mint-api`)
    /// to return a cached `MintResponse` (or `409 Conflict` on parameter mismatch) BEFORE proposing
    /// a new BFT epoch on retried requests.
    pub fn cached_mint_response(&self, req: &MintRequest) -> FedResult<Option<MintResponse>> {
        let Some(quote) = self.storage.load_deposit(&req.quote_id)? else {
            return Ok(None);
        };
        if quote.state != MintQuoteState::Issued {
            return Ok(None);
        }
        let req_hash = hash_mint_request(req);
        if quote.issued_request_hash == Some(req_hash) {
            if let Some(resp) = quote.issued_response {
                return Ok(Some(resp));
            }
        }
        Err(FedError::Conflict(format!(
            "mint quote {} already issued with different outputs",
            req.quote_id
        )))
    }

    /// Fast idempotency lookup for `POST /v1/swap` allowing API gateways (`scruple-mint-api`)
    /// to return a cached `SwapResponse` (or `409 Conflict` on parameter mismatch) BEFORE running
    /// expensive off-lock STARK verification on retried requests.
    pub fn cached_swap_response(&self, req: &SwapRequest) -> FedResult<Option<SwapResponse>> {
        if req.request_id.trim().is_empty() || req.nullifiers.is_empty() {
            return Ok(None);
        }
        let req_hash = hash_swap_request(req);
        if let Some(cached) = self.storage.load_swap_idempotency(
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
        )? {
            if cached.request_hash == req_hash {
                return Ok(Some(cached.response));
            }
            return Err(FedError::Conflict(
                "swap idempotency conflict: request_id or nullifiers[0] already committed with different parameters".into(),
            ));
        }
        Ok(None)
    }

    /// Fast idempotency lookup for `POST /v1/melt/xsl` allowing API gateways (`scruple-mint-api`)
    /// to return a cached `MeltResponse` (or `409 Conflict` on parameter mismatch) BEFORE running
    /// STARK verification or proposing a new BFT epoch on retried requests.
    pub fn cached_melt_response(&self, req: &MeltRequest) -> FedResult<Option<MeltResponse>> {
        if req.request_id.trim().is_empty() || req.nullifiers.is_empty() {
            return Ok(None);
        }
        let req_hash = hash_melt_request(req);
        if let Some(cached) = self.storage.load_melt_idempotency(
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
        )? {
            if cached.request_hash == req_hash {
                let rec = self
                    .storage
                    .load_melt(&cached.quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt quote {}", cached.quote_id)))?;
                return Ok(Some(melt_record_to_response(&rec, &req.request_id)));
            }
            return Err(FedError::Conflict(
                "melt idempotency conflict: request_id or nullifiers[0] already committed with different parameters".into(),
            ));
        }
        Ok(None)
    }

    /// Return whether fast confirmations are currently paused due to a detected L1 reorg/double-spend (H3).
    pub fn is_fast_confirmations_paused(&self) -> FedResult<bool> {
        Ok(self.load_state()?.fast_confirmations_paused)
    }

    /// M1B: Cheap local DB pre-validation for `POST /v1/mint/xsl` run BEFORE forwarding to the
    /// BFT leader or acquiring `commit_lock`.
    pub fn pre_validate_mint(&self, req: &MintRequest) -> FedResult<()> {
        let state = self.load_state()?;
        let quote = self
            .storage
            .load_deposit(&req.quote_id)?
            .ok_or_else(|| FedError::NotFound(format!("mint quote {}", req.quote_id)))?;
        if quote.state == MintQuoteState::Issued {
            let req_hash = hash_mint_request(req);
            if quote.issued_request_hash == Some(req_hash) {
                return Ok(());
            }
            return Err(FedError::Conflict(
                "mint quote already issued with different outputs".into(),
            ));
        }
        if quote.state != MintQuoteState::Paid {
            return Err(FedError::QuoteNotPaid(quote.state));
        }
        if req.tree_id != state.active_tree_id {
            return Err(FedError::InvalidRequest(format!(
                "mint tree_id {} != active_tree_id {}",
                req.tree_id, state.active_tree_id
            )));
        }
        let _ = validate_and_compute_mint_commitments(
            &self.federation_id,
            req.tree_id,
            quote.credited_grains,
            &req.outputs,
        )?;
        Ok(())
    }

    /// M1B: Cheap local DB pre-validation for `POST /v1/swap` run BEFORE off-lock STARK
    /// verification and BEFORE forwarding to BFT consensus.
    pub fn pre_validate_swap(&self, req: &SwapRequest) -> FedResult<()> {
        validate_swap_shape(req, &self.config.fees, &self.config.limits)?;
        let state = self.load_state()?;
        if req.out_tree_id != state.active_tree_id {
            return Err(FedError::InvalidRequest(format!(
                "out_tree_id {} != active_tree_id {}",
                req.out_tree_id, state.active_tree_id
            )));
        }
        let in_meta = self
            .storage
            .load_tree_meta(req.in_tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("in_tree_id {}", req.in_tree_id)))?;
        if in_meta.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(req.in_tree_id));
        }
        if !in_meta.is_valid_anchor_root(&req.anchor_root) {
            return Err(FedError::InvalidAnchorRoot(req.in_tree_id));
        }
        let states = self
            .storage
            .check_nullifier_states(req.in_tree_id, &req.nullifiers)?;
        for st in states {
            match st {
                scruple_cash_core::NullifierState::Unspent => {}
                scruple_cash_core::NullifierState::Spent => {
                    return Err(FedError::NullifierAlreadySpent);
                }
                scruple_cash_core::NullifierState::Pending => {
                    return Err(FedError::NullifierPending);
                }
                scruple_cash_core::NullifierState::Pruned => {
                    return Err(FedError::PrunedTree(req.in_tree_id));
                }
            }
        }
        Ok(())
    }

    /// M1B: Cheap local DB pre-validation for `POST /v1/melt/xsl` run BEFORE off-lock STARK
    /// verification and BEFORE forwarding to BFT consensus; rejects missing or `!= Unpaid` quotes
    /// immediately without ever entering STARK verification or BFT leader forwarding.
    pub fn pre_validate_melt(&self, req: &MeltRequest) -> FedResult<MeltQuote> {
        validate_melt_shape(req, &self.config.limits)?;
        let state = self.load_state()?;
        let quote = self
            .storage
            .load_melt(&req.quote_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt quote {}", req.quote_id)))?;
        if quote.state != MeltState::Unpaid {
            return Err(FedError::Conflict(format!(
                "melt quote {} already in state {:?}",
                req.quote_id, quote.state
            )));
        }
        if state.epoch_timestamp > quote.expiry_unix {
            return Err(FedError::QuoteExpired);
        }
        if req.out_tree_id != state.active_tree_id {
            return Err(FedError::InvalidRequest(format!(
                "out_tree_id {} != active_tree_id {}",
                req.out_tree_id, state.active_tree_id
            )));
        }
        let in_meta = self
            .storage
            .load_tree_meta(req.in_tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("in_tree_id {}", req.in_tree_id)))?;
        if in_meta.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(req.in_tree_id));
        }
        if !in_meta.is_valid_anchor_root(&req.anchor_root) {
            return Err(FedError::InvalidAnchorRoot(req.in_tree_id));
        }
        let states = self
            .storage
            .check_nullifier_states(req.in_tree_id, &req.nullifiers)?;
        for st in states {
            match st {
                scruple_cash_core::NullifierState::Unspent => {}
                scruple_cash_core::NullifierState::Spent => {
                    return Err(FedError::NullifierAlreadySpent);
                }
                scruple_cash_core::NullifierState::Pending => {
                    return Err(FedError::NullifierPending);
                }
                scruple_cash_core::NullifierState::Pruned => {
                    return Err(FedError::PrunedTree(req.in_tree_id));
                }
            }
        }
        Ok(melt_record_to_quote(&quote))
    }

    /// `POST /v1/swap`
    pub fn swap(&self, req: SwapRequest) -> FedResult<SwapResponse> {
        validate_swap_shape(&req, &self.config.fees, &self.config.limits)?;
        let req_hash = hash_swap_request(&req);

        // 1. Idempotency check BEFORE rejecting spent nullifiers (SIP-0002 §6.3).
        if let Some(cached) = self.storage.load_swap_idempotency(
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
        )? {
            if cached.request_hash == req_hash {
                return Ok(cached.response);
            }
            return Err(FedError::Conflict(
                "swap idempotency conflict: request_id or nullifiers[0] already committed with different parameters".into(),
            ));
        }

        // 2. Verify bind_digest independently from HTTP request payload.
        let expected_bind = compute_swap_bind_digest(&req.request_id, &req.recovery_hints);
        if req.bind_digest != expected_bind {
            return Err(FedError::InvalidRequest(
                "bind_digest does not match canonical swap request payload".into(),
            ));
        }

        // 3. Decode STARK proof off-lock and verify size cap.
        let proof_bytes = decode_stark_proof(
            &req.stark_proof_b64,
            self.config.limits.max_stark_proof_bytes,
        )?;

        // 4. Validate trees & anchor_root snapshot.
        let snapshot_state = self.load_state()?;
        if req.out_tree_id != snapshot_state.active_tree_id {
            return Err(FedError::InvalidRequest(format!(
                "out_tree_id {} != active_tree_id {}",
                req.out_tree_id, snapshot_state.active_tree_id
            )));
        }
        let in_meta = self
            .storage
            .load_tree_meta(req.in_tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("in_tree_id {}", req.in_tree_id)))?;
        if in_meta.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(req.in_tree_id));
        }
        if !in_meta.is_valid_anchor_root(&req.anchor_root) {
            return Err(FedError::InvalidAnchorRoot(req.in_tree_id));
        }

        // 5. Off-lock STARK verification (runs before acquiring state lock!).
        let statement = SwapMeltStatement {
            federation_id: self.federation_id,
            in_tree_id: req.in_tree_id,
            out_tree_id: req.out_tree_id,
            anchor_root: req.anchor_root,
            nullifiers: req.nullifiers.clone(),
            out_commitments: req.out_commitments.clone(),
            in_lock_hashes: req.in_lock_hashes.clone(),
            melt_amount: 0,
            fee: req.fee,
            bind_digest: req.bind_digest,
        };
        self.verifier.verify_swap_melt(&statement, &proof_bytes)?;

        // 6. Acquire BFT critical-section lock and commit atomically.
        let _guard = self.inner.lock().unwrap();

        // Re-check idempotency under lock in case of concurrent retry race.
        if let Some(cached) = self.storage.load_swap_idempotency(
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
        )? {
            if cached.request_hash == req_hash {
                return Ok(cached.response);
            }
            return Err(FedError::Conflict("swap idempotency conflict".into()));
        }

        let mut state = self.load_state()?;
        if req.out_tree_id != state.active_tree_id {
            return Err(FedError::Conflict(format!(
                "active_tree_id rotated to {} during swap verification; retry against new active tree",
                state.active_tree_id
            )));
        }

        // Verify P2PK/HTLC locks strictly against BFT consensus `epoch_timestamp` (never local wall clock!).
        verify_input_locks(
            &self.federation_id,
            req.in_tree_id,
            req.out_tree_id,
            &req.nullifiers,
            &req.out_commitments,
            &req.in_lock_hashes,
            0,
            req.fee,
            &req.bind_digest,
            &req.lock_witnesses,
            state.epoch_timestamp,
        )?;

        let wtx = self.storage.begin_write()?;
        // C6: Re-verify in_tree_id is NOT Pruned and anchor_root is still valid under lock + wtx!
        let in_meta_locked = FedStorage::load_tree_meta_in_wtx(&wtx, req.in_tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("in_tree_id {}", req.in_tree_id)))?;
        if in_meta_locked.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(req.in_tree_id));
        }
        if !in_meta_locked.is_valid_anchor_root(&req.anchor_root) {
            return Err(FedError::InvalidAnchorRoot(req.in_tree_id));
        }
        FedStorage::ensure_nullifiers_unspent_in_wtx(&wtx, req.in_tree_id, &req.nullifiers)?;

        state.epoch_id += 1;
        FedStorage::mark_nullifiers_spent_in_wtx(
            &wtx,
            req.in_tree_id,
            &req.nullifiers,
            state.epoch_id,
        )?;

        let (leaf_indices, out_meta) = if req.out_commitments.is_empty() {
            let meta = FedStorage::load_tree_meta_in_wtx(&wtx, req.out_tree_id)?
                .ok_or_else(|| FedError::NotFound(format!("tree {}", req.out_tree_id)))?;
            (Vec::new(), meta)
        } else {
            FedStorage::append_commitments_in_wtx(&wtx, req.out_tree_id, &req.out_commitments)?
        };

        if !req.recovery_hints.is_empty() {
            let hint_pairs: Vec<(u32, _)> = leaf_indices
                .iter()
                .zip(req.recovery_hints.iter())
                .map(|(&idx, h)| (idx, h.clone()))
                .collect();
            FedStorage::write_recovery_hints_in_wtx(&wtx, req.out_tree_id, &hint_pairs)?;
        }

        state.total_swap_fees_grains = state.total_swap_fees_grains.saturating_add(req.fee);
        state.fee_reserve_grains = state.fee_reserve_grains.saturating_add(req.fee);

        let att = EpochAttestation {
            federation_id: self.federation_id,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            tree_id: req.out_tree_id,
            leaf_count: out_meta.leaf_count,
            anchor_root: out_meta.current_root,
        };
        let guardian_sigs = self.quorum.attest_epoch(&att)?;
        let resp = SwapResponse {
            request_id: req.request_id.clone(),
            out_tree_id: req.out_tree_id,
            leaf_indices,
            new_root: out_meta.current_root,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            guardian_sigs: guardian_sigs.clone(),
        };

        FedStorage::write_epoch(
            &wtx,
            &StoredEpochHeader {
                epoch_id: state.epoch_id,
                epoch_timestamp: state.epoch_timestamp,
                active_tree_id: state.active_tree_id,
                tree_id: req.out_tree_id,
                leaf_count: out_meta.leaf_count,
                anchor_root: out_meta.current_root,
                guardian_sigs,
            },
        )?;
        FedStorage::prune_superseded_epochs_in_wtx(
            &wtx,
            state.epoch_id,
            usize::from(self.quorum.threshold),
            EPOCHS_TABLE_KEEP_TAIL,
            EPOCHS_INLINE_PRUNE_LIMIT,
        )?;
        FedStorage::write_swap_idempotency_in_wtx(
            &wtx,
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
            &StoredSwapIdempotency {
                request_hash: req_hash,
                response: resp.clone(),
            },
        )?;

        self.maybe_rotate_tree_in_wtx(&wtx, &mut state, &out_meta, false)?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        Ok(resp)
    }

    // -----------------------------------------------------------------------
    // 4. Melting endpoints (§6.4, Confirmation-Gated Atomic State Machine)
    // -----------------------------------------------------------------------

    /// `POST /v1/melt/quote/xsl`
    pub fn create_melt_quote(&self, req: MeltQuoteRequest) -> FedResult<MeltQuote> {
        let (addr_ver, addr_hash) = parse_bech32m_for_network(&req.address, self.config.network)?;
        if req.amount_grains < self.config.limits.min_melt_grains.max(DUST_FLOOR)
            || req.amount_grains > self.config.limits.max_melt_grains
        {
            return Err(FedError::InvalidRequest(format!(
                "melt amount {} outside bounds {}..={}",
                req.amount_grains,
                self.config.limits.min_melt_grains.max(DUST_FLOOR),
                self.config.limits.max_melt_grains
            )));
        }

        let _guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        if self.config.max_active_unpaid_melt_quotes > 0 {
            let active_unpaid = self
                .storage
                .count_active_unpaid_melts(state.epoch_timestamp)?;
            if active_unpaid >= self.config.max_active_unpaid_melt_quotes {
                return Err(FedError::PolicyViolation(format!(
                    "active unpaid melt quote cap reached ({active_unpaid}/{})",
                    self.config.max_active_unpaid_melt_quotes
                )));
            }
        }
        let seq = state.next_quote_seq;
        state.next_quote_seq += 1;
        let quote_id = format!("mlq_{seq:016x}");

        let fee_reserve_grains = match req.speed {
            MeltSpeed::Batched => self.config.fees.min_melt_fee_reserve_grains,
            MeltSpeed::Immediate => self
                .config
                .fees
                .min_melt_fee_reserve_grains
                .saturating_mul(2),
        };
        let expiry_unix = state
            .epoch_timestamp
            .saturating_add(self.config.melt_quote_ttl_secs);

        let record = StoredMeltRecord {
            quote_id: quote_id.clone(),
            request_id: None,
            recipient_address: req.address.clone(),
            recipient_addr_version: addr_ver,
            recipient_addr_hash: addr_hash,
            payout_amount_grains: req.amount_grains,
            fee_reserve_grains,
            speed: req.speed,
            state: MeltState::Unpaid,
            created_epoch_ts: state.epoch_timestamp,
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
            last_epoch_id: state.epoch_id,
            last_epoch_timestamp: state.epoch_timestamp,
            guardian_sigs: Vec::new(),
        };

        let wtx = self.storage.begin_write()?;
        FedStorage::write_melt_in_wtx(&wtx, &record)?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        Ok(melt_record_to_quote(&record))
    }

    /// `GET /v1/melt/quote/xsl/{quote_id}`
    pub fn get_melt_quote(&self, quote_id: &str) -> FedResult<MeltQuote> {
        let rec = self
            .storage
            .load_melt(quote_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt quote {quote_id}")))?;
        Ok(melt_record_to_quote(&rec))
    }

    /// `POST /v1/melt/xsl`
    ///
    /// Transitions `UNPAID -> PENDING | AWAITING_REFILL`:
    /// - Locks `nullifiers` strictly in `PENDING_NULLIFIERS_TABLE` (NEVER `SPENT` on submit!).
    /// - Holds change `out_commitments` & `recovery_hints` in `MELTS_TABLE` without appending them
    ///   to `out_tree_id` until L1 reaches `>= standard_confirmations`.
    /// - Idempotent on retry by `(request_id)` or `(in_tree_id, nullifiers[0])`.
    pub fn melt(&self, req: MeltRequest) -> FedResult<MeltResponse> {
        validate_melt_shape(&req, &self.config.limits)?;
        let req_hash = hash_melt_request(&req);

        // 1. Idempotency check BEFORE rejecting pending/spent nullifiers (SIP-0002 §6.4).
        if let Some(cached) = self.storage.load_melt_idempotency(
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
        )? {
            if cached.request_hash == req_hash {
                let rec = self
                    .storage
                    .load_melt(&cached.quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt quote {}", cached.quote_id)))?;
                return Ok(melt_record_to_response(&rec, &req.request_id));
            }
            return Err(FedError::Conflict(
                "melt idempotency conflict: request_id or nullifiers[0] already committed with different parameters".into(),
            ));
        }

        // 2. Load quote & verify canonical melt bind_digest.
        let quote_snap = self
            .storage
            .load_melt(&req.quote_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt quote {}", req.quote_id)))?;
        if quote_snap.state == MeltState::Expired {
            return Err(FedError::QuoteExpired);
        }
        if quote_snap.state != MeltState::Unpaid {
            return Err(FedError::Conflict(format!(
                "melt quote {} already in state {:?}",
                req.quote_id, quote_snap.state
            )));
        }

        let refund_note_id = req.refund_note_id.unwrap_or([0u8; 32]);
        let refund_lock_hash = req.refund_lock_hash.unwrap_or(BEARER_LOCK_HASH);
        let expected_bind = compute_melt_bind_digest_with_refund(
            &req.request_id,
            &req.quote_id,
            quote_snap.recipient_addr_version,
            &quote_snap.recipient_addr_hash,
            quote_snap.payout_amount_grains,
            &refund_note_id,
            &refund_lock_hash,
            &req.recovery_hints,
            req.refund_recovery_hint.as_ref(),
        );
        if req.bind_digest != expected_bind {
            return Err(FedError::InvalidRequest(
                "bind_digest does not match canonical melt request payload".into(),
            ));
        }

        let proof_bytes = decode_stark_proof(
            &req.stark_proof_b64,
            self.config.limits.max_stark_proof_bytes,
        )?;

        let snapshot_state = self.load_state()?;
        if snapshot_state.epoch_timestamp > quote_snap.expiry_unix {
            return Err(FedError::QuoteExpired);
        }
        if req.out_tree_id != snapshot_state.active_tree_id {
            return Err(FedError::InvalidRequest(format!(
                "out_tree_id {} != active_tree_id {}",
                req.out_tree_id, snapshot_state.active_tree_id
            )));
        }
        let in_meta = self
            .storage
            .load_tree_meta(req.in_tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("in_tree_id {}", req.in_tree_id)))?;
        if in_meta.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(req.in_tree_id));
        }
        if !in_meta.is_valid_anchor_root(&req.anchor_root) {
            return Err(FedError::InvalidAnchorRoot(req.in_tree_id));
        }

        let melt_amount = quote_snap
            .payout_amount_grains
            .checked_add(quote_snap.fee_reserve_grains)
            .ok_or_else(|| FedError::InvalidRequest("melt_amount overflow".into()))?;
        validate_non_negative_amount(melt_amount)?;

        // 3. Off-lock STARK verification.
        let statement = SwapMeltStatement {
            federation_id: self.federation_id,
            in_tree_id: req.in_tree_id,
            out_tree_id: req.out_tree_id,
            anchor_root: req.anchor_root,
            nullifiers: req.nullifiers.clone(),
            out_commitments: req.out_commitments.clone(),
            in_lock_hashes: req.in_lock_hashes.clone(),
            melt_amount,
            fee: req.fee,
            bind_digest: req.bind_digest,
        };
        self.verifier.verify_swap_melt(&statement, &proof_bytes)?;

        // 4. Acquire BFT lock and atomically transition UNPAID -> PENDING | AWAITING_REFILL.
        let _guard = self.inner.lock().unwrap();
        if let Some(cached) = self.storage.load_melt_idempotency(
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
        )? {
            if cached.request_hash == req_hash {
                let rec = self
                    .storage
                    .load_melt(&cached.quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt quote {}", cached.quote_id)))?;
                return Ok(melt_record_to_response(&rec, &req.request_id));
            }
            return Err(FedError::Conflict("melt idempotency conflict".into()));
        }

        let mut quote = self
            .storage
            .load_melt(&req.quote_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt quote {}", req.quote_id)))?;
        if quote.state == MeltState::Expired {
            return Err(FedError::QuoteExpired);
        }
        if quote.state != MeltState::Unpaid {
            return Err(FedError::Conflict(format!(
                "melt quote {} already in state {:?}",
                req.quote_id, quote.state
            )));
        }

        let mut state = self.load_state()?;
        if state.epoch_timestamp > quote.expiry_unix {
            return Err(FedError::QuoteExpired);
        }
        // C6: Re-verify out_tree_id == active_tree_id under lock in case a rotation occurred off-lock.
        if req.out_tree_id != state.active_tree_id {
            return Err(FedError::Conflict(format!(
                "active_tree_id rotated to {} during melt verification; retry against new active tree",
                state.active_tree_id
            )));
        }

        // Verify any P2PK/HTLC input locks strictly against BFT consensus `epoch_timestamp`.
        verify_input_locks(
            &self.federation_id,
            req.in_tree_id,
            req.out_tree_id,
            &req.nullifiers,
            &req.out_commitments,
            &req.in_lock_hashes,
            melt_amount,
            req.fee,
            &req.bind_digest,
            &req.lock_witnesses,
            state.epoch_timestamp,
        )?;

        // Check unreserved Hot Pool liquidity to decide PENDING vs AWAITING_REFILL.
        let avail_hot: u64 = self
            .storage
            .list_vault_utxos()?
            .iter()
            .filter(|u| {
                u.tier == VaultTier::HotPayoutPool && u.mature && u.reserved_by_batch.is_none()
            })
            .map(|u| u.utxo.output.amount)
            .sum();
        let next_state = if avail_hot >= quote.payout_amount_grains {
            MeltState::Pending
        } else {
            MeltState::AwaitingRefill
        };

        let active_meta = self
            .storage
            .load_tree_meta(state.active_tree_id)?
            .ok_or_else(|| FedError::Storage("missing active tree meta".into()))?;

        let wtx = self.storage.begin_write()?;
        // C6: Re-verify in_tree_id is NOT Pruned and anchor_root is still valid under lock + wtx!
        let in_meta_locked = FedStorage::load_tree_meta_in_wtx(&wtx, req.in_tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("in_tree_id {}", req.in_tree_id)))?;
        if in_meta_locked.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(req.in_tree_id));
        }
        if !in_meta_locked.is_valid_anchor_root(&req.anchor_root) {
            return Err(FedError::InvalidAnchorRoot(req.in_tree_id));
        }
        FedStorage::ensure_nullifiers_unspent_in_wtx(&wtx, req.in_tree_id, &req.nullifiers)?;
        // Lock nullifiers strictly in PENDING_NULLIFIERS_TABLE (NOT SPENT!).
        FedStorage::lock_nullifiers_pending_in_wtx(
            &wtx,
            req.in_tree_id,
            &req.nullifiers,
            &quote.quote_id,
        )?;

        state.epoch_id += 1;
        let att = EpochAttestation {
            federation_id: self.federation_id,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            tree_id: state.active_tree_id,
            leaf_count: active_meta.leaf_count,
            anchor_root: active_meta.current_root,
        };
        let guardian_sigs = self.quorum.attest_epoch(&att)?;

        quote.request_id = Some(req.request_id.clone());
        quote.state = next_state;
        quote.in_tree_id = Some(req.in_tree_id);
        quote.out_tree_id = Some(req.out_tree_id);
        quote.nullifiers = req.nullifiers.clone();
        quote.pending_out_commitments = req.out_commitments.clone();
        quote.pending_hints = req.recovery_hints.clone();
        quote.fee_grains = req.fee;
        quote.bind_digest = req.bind_digest;
        quote.refund_note_id = if refund_note_id != [0u8; 32] {
            Some(refund_note_id)
        } else {
            None
        };
        quote.refund_lock_hash = if refund_note_id != [0u8; 32] {
            Some(refund_lock_hash)
        } else {
            None
        };
        quote.refund_recovery_hint = if refund_note_id != [0u8; 32] {
            req.refund_recovery_hint.clone()
        } else {
            None
        };
        quote.last_epoch_id = state.epoch_id;
        quote.last_epoch_timestamp = state.epoch_timestamp;
        quote.guardian_sigs = guardian_sigs.clone();

        FedStorage::write_melt_in_wtx(&wtx, &quote)?;
        FedStorage::write_melt_idempotency_in_wtx(
            &wtx,
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
            &StoredMeltIdempotency {
                request_hash: req_hash,
                quote_id: quote.quote_id.clone(),
            },
        )?;
        FedStorage::write_epoch(
            &wtx,
            &StoredEpochHeader {
                epoch_id: state.epoch_id,
                epoch_timestamp: state.epoch_timestamp,
                active_tree_id: state.active_tree_id,
                tree_id: state.active_tree_id,
                leaf_count: active_meta.leaf_count,
                anchor_root: active_meta.current_root,
                guardian_sigs,
            },
        )?;
        FedStorage::prune_superseded_epochs_in_wtx(
            &wtx,
            state.epoch_id,
            usize::from(self.quorum.threshold),
            EPOCHS_TABLE_KEEP_TAIL,
            EPOCHS_INLINE_PRUNE_LIMIT,
        )?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        Ok(melt_record_to_response(&quote, &req.request_id))
    }

    // -----------------------------------------------------------------------
    // 5. Nullifier check & BIP-39 recovery endpoints (§6.5)
    // -----------------------------------------------------------------------

    /// `POST /v1/checkstate`
    pub fn check_state(&self, req: CheckStateRequest) -> FedResult<CheckStateResponse> {
        if req.nullifiers.len() > MAX_CHECKSTATE_BATCH {
            return Err(FedError::InvalidRequest(format!(
                "checkstate batch size {} exceeds max {MAX_CHECKSTATE_BATCH}",
                req.nullifiers.len()
            )));
        }
        let states = self
            .storage
            .check_nullifier_states(req.tree_id, &req.nullifiers)?;
        Ok(CheckStateResponse {
            tree_id: req.tree_id,
            states,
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
    // 6. L1 Synchronization & Confirmation-Gated Melt Finalization / Refunds
    // -----------------------------------------------------------------------

    /// Poll the local Scruple L1 full node to:
    /// 1. Refresh Cold Reserve & Hot Payout Pool UTXOs,
    /// 2. Track pending & 30-day late deposits (auto re-opening `EXPIRED -> PAID`),
    /// 3. Detect double-spend fraud proofs & handle fast-conf reorg loss absorption,
    /// 4. Finalize melt batches at `>= standard_confirmations` (`PENDING -> SPENT` + append held change),
    /// 5. Retry / FSS-RBF `bump_tx` on mempool eviction, congestion, or L1 reorg,
    /// 6. Execute mandatory anti-zombie Hot Pool self-spend before transitioning timed-out melts to `REFUNDED`.
    pub fn tick_l1_sync(&self) -> FedResult<L1SyncReport> {
        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let mut report = L1SyncReport::default();

        let chain_info = self.rpc.info()?;
        report.l1_height = chain_info.height;
        let dsproofs = self.rpc.dsproofs()?;
        let ds_txids: BTreeSet<String> = dsproofs.iter().map(|d| d.original_txid.clone()).collect();

        // 1. Sync Cold & Hot vault UTXOs from L1 (authoritatively preserving active batch &
        //    vault-transfer reservations even across L1 reorgs, C5).
        let existing_utxos = self.storage.list_vault_utxos()?;
        let active_reservations = self.active_utxo_reservations()?;
        let tracked_hashes = guard.vault_keys.tracked_addr_hashes(None);
        let l1_utxos = self.fetch_batched_utxos(&tracked_hashes)?;

        let mut synced_utxos = Vec::with_capacity(l1_utxos.len());
        let mut new_outpoints = BTreeSet::new();
        for su in l1_utxos {
            if let Some(derived) = guard.vault_keys.lookup_by_hash(&su.utxo.output.addr_hash) {
                let reserved = active_reservations.get(&su.outpoint).cloned();
                match derived.tier {
                    VaultTier::ColdReserve => {
                        report.cold_vault_balance_grains = report
                            .cold_vault_balance_grains
                            .saturating_add(su.utxo.output.amount);
                    }
                    VaultTier::HotPayoutPool => {
                        report.hot_pool_balance_grains = report
                            .hot_pool_balance_grains
                            .saturating_add(su.utxo.output.amount);
                    }
                }
                new_outpoints.insert(su.outpoint);
                synced_utxos.push(VaultUtxoRecord {
                    tier: derived.tier,
                    derivation_index: derived.index,
                    outpoint: su.outpoint,
                    utxo: su.utxo,
                    mature: su.mature,
                    reserved_by_batch: reserved,
                });
            }
        }

        {
            let wtx = self.storage.begin_write()?;
            for old in &existing_utxos {
                if !new_outpoints.contains(&old.outpoint) {
                    FedStorage::remove_vault_utxo_in_wtx(&wtx, &old.outpoint)?;
                }
            }
            for rec in &synced_utxos {
                FedStorage::write_vault_utxo_in_wtx(&wtx, rec)?;
            }
            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        }

        // 2. Sync deposit quotes (including 30-day late-deposit re-opening, additional-deposit
        //    crediting on Paid/Issued quotes, & fast-conf reorg check).
        let mut deposits = self.storage.list_all_deposits()?;
        deposits.sort_by(|a, b| a.quote_id.cmp(&b.quote_id));
        let fed_txids = self.federation_originated_txids(true)?;
        let now = state.epoch_timestamp;
        let std_confs = self.config.l1_policy.standard_confirmations;
        let mut deposit_updates = Vec::new();
        let mut credited_outpoints_to_mark: Vec<(String, Vec<(Hash32, u32)>)> = Vec::new();
        let mut newly_claimed_outpoints: BTreeSet<(Hash32, u32)> = BTreeSet::new();
        let mut state_dirty = false;
        let mut signer_dirty = false;

        // Track addresses that have at least one uncredited live UTXO so expired / Paid / Issued
        // quotes with no new on-chain UTXOs don't incur unnecessary `address_history` RPCs.
        let mut addrs_with_uncredited_utxo: BTreeSet<Hash32> = BTreeSet::new();
        for rec in &synced_utxos {
            if self
                .storage
                .is_deposit_outpoint_credited(&rec.utxo.txid, rec.outpoint.out_index)?
                .is_none()
            {
                addrs_with_uncredited_utxo.insert(rec.utxo.output.addr_hash);
            }
        }

        // Batch `address_history` across all quotes that either are unexpired Unpaid/SeenMempool
        // (for 0-conf mempool / double-spend visibility) OR have an uncredited live UTXO.
        let mut addrs_to_scan: Vec<Hash32> = Vec::new();
        let mut seen_scan_addrs: BTreeSet<Hash32> = BTreeSet::new();
        for q in &deposits {
            if is_supplemental_quote_id(&q.quote_id) || now > q.monitor_until_unix {
                continue;
            }
            let needs_scan = match q.state {
                MintQuoteState::Unpaid | MintQuoteState::SeenMempool => {
                    now <= q.expiry_unix || addrs_with_uncredited_utxo.contains(&q.addr_hash)
                }
                MintQuoteState::Expired | MintQuoteState::Paid | MintQuoteState::Issued => {
                    addrs_with_uncredited_utxo.contains(&q.addr_hash)
                }
                MintQuoteState::DoubleSpendDetected => false,
            };
            if needs_scan && seen_scan_addrs.insert(q.addr_hash) {
                addrs_to_scan.push(q.addr_hash);
            }
        }
        let history_by_addr = self.fetch_batched_address_history(&addrs_to_scan, true)?;

        for mut q in deposits {
            // Fast-conf reorg safety check on already-ISSUED fast-confirmed quotes (§8.6, H3).
            if q.state == MintQuoteState::Issued
                && q.used_fast_confirmations
                && !q.fast_reorg_absorbed
            {
                let mut txids_to_check = q.credited_l1_txids.clone();
                if let Some(primary) = q.l1_txid {
                    if !txids_to_check.contains(&primary) {
                        txids_to_check.push(primary);
                    }
                }
                let mut orphaned = false;
                for txid in txids_to_check {
                    let tx_info = self.rpc.get_tx(&txid)?;
                    let tx_orphaned = match &tx_info {
                        None => true,
                        Some(ti) => ti.double_spend_detected || ds_txids.contains(&ti.txid),
                    };
                    if tx_orphaned {
                        orphaned = true;
                        break;
                    }
                }
                if orphaned {
                    state.fast_confirmations_paused = true;
                    state_dirty = true;
                    if q.credited_grains <= state.fee_reserve_grains {
                        state.fee_reserve_grains -= q.credited_grains;
                        q.fast_reorg_absorbed = true;
                        report.fast_reorgs_absorbed += 1;
                        deposit_updates.push(q);
                    } else {
                        let _ = guard.hot_signer.trip(format!(
                            "fast-conf reorg loss ({}) exceeds fee_reserve_grains ({})",
                            q.credited_grains, state.fee_reserve_grains
                        ));
                        signer_dirty = true;
                    }
                    continue;
                }
            }

            if is_supplemental_quote_id(&q.quote_id)
                || q.state == MintQuoteState::DoubleSpendDetected
                || now > q.monitor_until_unix
            {
                continue;
            }
            let addr_hex = hex::encode(q.addr_hash);
            let history = history_by_addr
                .get(&addr_hex)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            // Late deposits arriving after expiry and additional deposits on Paid/Issued quotes
            // require standard_confirmations (H3).
            let base_needed = if matches!(
                q.state,
                MintQuoteState::Expired | MintQuoteState::Paid | MintQuoteState::Issued
            ) || now > q.expiry_unix
                || state.fast_confirmations_paused
            {
                std_confs
            } else {
                q.required_confirmations
            };

            // Collect candidate non-federation, uncredited outputs paying `q.addr_hash` (C2).
            let mut candidate_entries: Vec<(Hash32, u64, u64, bool, Vec<u32>)> = Vec::new();
            let mut fast_candidate_sum: u64 = 0;
            for entry in history {
                let Ok(raw_txid) = hex::decode(&entry.txid) else {
                    continue;
                };
                let Ok(txid) = Hash32::try_from(raw_txid) else {
                    continue;
                };
                // C2: Never credit federation-originated melt/sweep/transfer txs as user deposits.
                if fed_txids.contains(&txid) {
                    continue;
                }
                let mut received: u64 = 0;
                let mut out_indices: Vec<u32> = Vec::new();
                for o in &entry.wallet_outputs {
                    if o.addr_hash != addr_hex {
                        continue;
                    }
                    if newly_claimed_outpoints.contains(&(txid, o.out_index))
                        || self
                            .storage
                            .is_deposit_outpoint_credited(&txid, o.out_index)?
                            .is_some()
                    {
                        continue;
                    }
                    received = received.saturating_add(o.amount);
                    out_indices.push(o.out_index);
                }
                if received == 0 {
                    continue;
                }
                let has_ds = ds_txids.contains(&entry.txid);
                if entry.confirmations >= base_needed {
                    fast_candidate_sum = fast_candidate_sum.saturating_add(received);
                }
                candidate_entries.push((txid, received, entry.confirmations, has_ds, out_indices));
            }

            // H3: Enforce `standard_confirmations` whenever the actual deposited amount exceeds
            // `fast_mint_max_grains` (prevents bypassing fast-mint cap via overpaid small quotes!).
            let needed = if fast_candidate_sum > self.config.l1_policy.fast_mint_max_grains {
                std_confs
            } else {
                base_needed
            };

            // Sum ALL confirmed outputs (>= needed confs) paying `q.addr_hash` so double-paying a
            // quote credits the full confirmed sum rather than silently dropping a second payment.
            let mut ready_amount: u64 = 0;
            let mut ready_min_confs: Option<u64> = None;
            let mut ready_primary_txid: Option<(Hash32, u64)> = None; // (txid, confs)
            let mut ready_outpoints: Vec<(Hash32, u32)> = Vec::new();
            let mut ready_txids: Vec<Hash32> = Vec::new();
            let mut best_pending_confirmed: Option<(Hash32, u64, u64)> = None; // (txid, amount, confs)
            let mut best_mempool: Option<(Hash32, u64, bool)> = None; // (txid, amount, ds)

            for (txid, received, confs, has_ds, out_indices) in candidate_entries {
                if confs >= needed {
                    ready_amount = ready_amount.saturating_add(received);
                    ready_min_confs = Some(ready_min_confs.map(|c| c.min(confs)).unwrap_or(confs));
                    let replace = ready_primary_txid
                        .map(|(cur_txid, c)| confs > c || (confs == c && txid < cur_txid))
                        .unwrap_or(true);
                    if replace {
                        ready_primary_txid = Some((txid, confs));
                    }
                    if !ready_txids.contains(&txid) {
                        ready_txids.push(txid);
                    }
                    for oi in out_indices {
                        ready_outpoints.push((txid, oi));
                    }
                } else if confs > 0 {
                    let replace = best_pending_confirmed
                        .map(|(cur_txid, _, c)| confs > c || (confs == c && txid < cur_txid))
                        .unwrap_or(true);
                    if replace {
                        best_pending_confirmed = Some((txid, received, confs));
                    }
                } else {
                    best_mempool = Some((txid, received, has_ds));
                }
            }
            ready_outpoints.sort();
            ready_outpoints.dedup();

            // Handle additional confirmed deposits on already-Paid or already-Issued quotes (#4),
            // auto-splitting oversized deposits (> max_mint_grains) into <= max_mint_grains quotes.
            if matches!(q.state, MintQuoteState::Paid | MintQuoteState::Issued) {
                if ready_amount > self.max_confirmable_deposit_grains()
                    && !ready_outpoints.is_empty()
                {
                    report.deposits_exceeding_split_cap += 1;
                    eprintln!(
                        "[scruple-mint] warning: top-up deposit on quote {} ({ready_amount} grains) exceeds auto-split cap ({} grains = {} x max_mint_grains); manual intervention required",
                        q.quote_id,
                        self.max_confirmable_deposit_grains(),
                        MAX_DEPOSIT_SPLIT_CHUNKS
                    );
                } else if ready_amount >= self.config.limits.min_mint_grains
                    && ready_amount <= self.max_confirmable_deposit_grains()
                    && !ready_outpoints.is_empty()
                {
                    let confs = ready_min_confs.unwrap_or(std_confs);
                    let primary_txid = ready_primary_txid
                        .map(|(t, _)| t)
                        .unwrap_or(ready_outpoints[0].0);
                    let (primary_new_credit, supplementals) = plan_confirm_deposit_chunks(
                        &q.quote_id,
                        q.state,
                        q.credited_grains,
                        ready_amount,
                        &ready_outpoints,
                        self.config.limits.min_mint_grains,
                        self.config.limits.max_mint_grains,
                    );
                    if let Some(new_credited) = primary_new_credit {
                        q.credited_grains = new_credited;
                        for txid in ready_txids {
                            if !q.credited_l1_txids.contains(&txid) {
                                q.credited_l1_txids.push(txid);
                            }
                        }
                        for &op in &ready_outpoints {
                            newly_claimed_outpoints.insert(op);
                        }
                        credited_outpoints_to_mark.push((q.quote_id.clone(), ready_outpoints));
                        report.deposits_paid += 1;
                        deposit_updates.push(q);
                    } else if let Some((first_sup_id, _)) = supplementals.first() {
                        if self.storage.load_deposit(first_sup_id)?.is_none() {
                            let mark_qid = first_sup_id.clone();
                            let mut created_sups = Vec::with_capacity(supplementals.len());
                            for (sup_id, chunk_grains) in supplementals {
                                let mq_digest = compute_mint_quote_attestation_digest(
                                    &self.federation_id,
                                    &sup_id,
                                    &q.address,
                                    chunk_grains,
                                    q.expiry_unix,
                                );
                                let guardian_sigs = if self.quorum.is_distributed_single_key() {
                                    vec![self.quorum.sign_local_digest(&mq_digest)?]
                                } else {
                                    self.quorum.sign_quorum_digest(&mq_digest)?
                                };
                                let sup = StoredDepositQuote {
                                    quote_id: sup_id.clone(),
                                    tier: q.tier,
                                    derivation_index: q.derivation_index,
                                    address: q.address.clone(),
                                    addr_hash: q.addr_hash,
                                    requested_amount_grains: chunk_grains,
                                    credited_grains: chunk_grains,
                                    confirmations: confs,
                                    required_confirmations: std_confs,
                                    state: MintQuoteState::Paid,
                                    created_unix: now,
                                    expiry_unix: q.expiry_unix,
                                    monitor_until_unix: q.monitor_until_unix,
                                    l1_txid: Some(primary_txid),
                                    used_fast_confirmations: false,
                                    fast_reorg_absorbed: false,
                                    issued_request_hash: None,
                                    issued_response: None,
                                    guardian_sigs,
                                    credited_l1_txids: ready_txids.clone(),
                                    additional_quote_ids: Vec::new(),
                                };
                                if !q.additional_quote_ids.contains(&sup_id) {
                                    q.additional_quote_ids.push(sup_id);
                                }
                                created_sups.push(sup);
                            }
                            for &op in &ready_outpoints {
                                newly_claimed_outpoints.insert(op);
                            }
                            credited_outpoints_to_mark.push((mark_qid, ready_outpoints));
                            report.deposits_paid += 1;
                            deposit_updates.push(q);
                            deposit_updates.extend(created_sups);
                        }
                    }
                }
                continue;
            }

            let prev_confs = q.confirmations;
            let prev_txid = q.l1_txid;

            if ready_amount > 0 {
                if let Some((txid, _)) = ready_primary_txid {
                    q.l1_txid = Some(txid);
                }
                q.confirmations = ready_min_confs.unwrap_or(needed);
                let max_confirmable = self.max_confirmable_deposit_grains();
                if ready_amount > max_confirmable && !ready_outpoints.is_empty() {
                    report.deposits_exceeding_split_cap += 1;
                    eprintln!(
                        "[scruple-mint] warning: deposit on quote {} ({ready_amount} grains) exceeds auto-split cap ({max_confirmable} grains = {} x max_mint_grains); manual intervention required",
                        q.quote_id,
                        MAX_DEPOSIT_SPLIT_CHUNKS
                    );
                }
                let within_bounds = ready_amount >= self.config.limits.min_mint_grains
                    && ready_amount <= max_confirmable;
                if within_bounds {
                    let was_expired = q.state == MintQuoteState::Expired;
                    let (primary_new_credit, supplementals) = plan_confirm_deposit_chunks(
                        &q.quote_id,
                        q.state,
                        q.credited_grains,
                        ready_amount,
                        &ready_outpoints,
                        self.config.limits.min_mint_grains,
                        self.config.limits.max_mint_grains,
                    );
                    let primary_txid = q.l1_txid.unwrap_or(ready_outpoints[0].0);
                    q.state = MintQuoteState::Paid;
                    q.credited_grains = primary_new_credit.unwrap_or(ready_amount);
                    q.used_fast_confirmations = needed < std_confs;
                    q.credited_l1_txids = ready_txids.clone();
                    let mut created_sups = Vec::with_capacity(supplementals.len());
                    for (sup_id, chunk_grains) in supplementals {
                        let mq_digest = compute_mint_quote_attestation_digest(
                            &self.federation_id,
                            &sup_id,
                            &q.address,
                            chunk_grains,
                            q.expiry_unix,
                        );
                        let guardian_sigs = if self.quorum.is_distributed_single_key() {
                            vec![self.quorum.sign_local_digest(&mq_digest)?]
                        } else {
                            self.quorum.sign_quorum_digest(&mq_digest)?
                        };
                        let sup = StoredDepositQuote {
                            quote_id: sup_id.clone(),
                            tier: q.tier,
                            derivation_index: q.derivation_index,
                            address: q.address.clone(),
                            addr_hash: q.addr_hash,
                            requested_amount_grains: chunk_grains,
                            credited_grains: chunk_grains,
                            confirmations: q.confirmations,
                            required_confirmations: std_confs,
                            state: MintQuoteState::Paid,
                            created_unix: now,
                            expiry_unix: q.expiry_unix,
                            monitor_until_unix: q.monitor_until_unix,
                            l1_txid: Some(primary_txid),
                            used_fast_confirmations: false,
                            fast_reorg_absorbed: false,
                            issued_request_hash: None,
                            issued_response: None,
                            guardian_sigs,
                            credited_l1_txids: ready_txids.clone(),
                            additional_quote_ids: Vec::new(),
                        };
                        if !q.additional_quote_ids.contains(&sup_id) {
                            q.additional_quote_ids.push(sup_id);
                        }
                        created_sups.push(sup);
                    }
                    for &op in &ready_outpoints {
                        newly_claimed_outpoints.insert(op);
                    }
                    credited_outpoints_to_mark.push((q.quote_id.clone(), ready_outpoints));
                    if was_expired {
                        report.late_deposits_reopened += 1;
                    }
                    report.deposits_paid += 1;
                    deposit_updates.push(q);
                    deposit_updates.extend(created_sups);
                    continue;
                } else if q.state == MintQuoteState::Unpaid {
                    q.state = MintQuoteState::SeenMempool;
                    report.deposits_seen_mempool += 1;
                    deposit_updates.push(q);
                    continue;
                } else if matches!(
                    q.state,
                    MintQuoteState::SeenMempool | MintQuoteState::Expired
                ) && (q.state == MintQuoteState::Expired || now <= q.expiry_unix)
                    && (q.confirmations != prev_confs || q.l1_txid != prev_txid)
                {
                    deposit_updates.push(q);
                    continue;
                }
            } else if let Some((txid, _amount, confs)) = best_pending_confirmed {
                q.l1_txid = Some(txid);
                q.confirmations = confs;
                if q.state == MintQuoteState::Unpaid {
                    q.state = MintQuoteState::SeenMempool;
                    report.deposits_seen_mempool += 1;
                    deposit_updates.push(q);
                    continue;
                } else if matches!(
                    q.state,
                    MintQuoteState::SeenMempool | MintQuoteState::Expired
                ) && (q.state == MintQuoteState::Expired || now <= q.expiry_unix)
                    && (q.confirmations != prev_confs || q.l1_txid != prev_txid)
                {
                    deposit_updates.push(q);
                    continue;
                }
            } else if let Some((txid, _amount, has_ds)) = best_mempool {
                q.l1_txid = Some(txid);
                q.confirmations = 0;
                if has_ds {
                    q.state = MintQuoteState::DoubleSpendDetected;
                    state.fast_confirmations_paused = true;
                    state_dirty = true;
                    report.deposits_double_spend_detected += 1;
                    deposit_updates.push(q);
                    continue;
                }
                if q.state == MintQuoteState::Unpaid {
                    q.state = MintQuoteState::SeenMempool;
                    report.deposits_seen_mempool += 1;
                    deposit_updates.push(q);
                    continue;
                } else if q.state == MintQuoteState::SeenMempool
                    && now <= q.expiry_unix
                    && (q.confirmations != prev_confs || q.l1_txid != prev_txid)
                {
                    deposit_updates.push(q);
                    continue;
                }
            }

            // Expire unpaid quotes past `expiry_unix` (still monitored until `monitor_until_unix`!).
            if matches!(
                q.state,
                MintQuoteState::Unpaid | MintQuoteState::SeenMempool
            ) && now > q.expiry_unix
            {
                q.state = MintQuoteState::Expired;
                report.deposits_expired += 1;
                deposit_updates.push(q);
            }
        }

        if !deposit_updates.is_empty() || state_dirty || signer_dirty {
            let wtx = self.storage.begin_write()?;
            for (qid, outpoints) in &credited_outpoints_to_mark {
                FedStorage::mark_deposit_outpoints_credited_in_wtx(&wtx, outpoints, qid)?;
            }
            for q in &deposit_updates {
                FedStorage::write_deposit_in_wtx(&wtx, q)?;
            }
            if state_dirty {
                FedStorage::write_fed_state(&wtx, &state)?;
            }
            if signer_dirty {
                FedStorage::write_hot_signer_in_wtx(&wtx, &guard.hot_signer)?;
            }
            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        }
        // In distributed BFT mode, unpaid melt expiry runs deterministically inside `AdvanceClock`
        // across all replicas; only run local melt expiry here in standalone single-process mode.
        if !self.quorum.is_distributed_single_key() {
            let wtx = self.storage.begin_write()?;
            let expired_melts = FedStorage::expire_unpaid_melts_in_wtx(&wtx, now)?;
            if expired_melts > 0 {
                wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
            }
        }

        // 2b. Reconcile pending Cold -> Hot refills and Hot -> Cold surplus sweeps (H7 + C5 WAL).
        let vault_transfers = self.storage.list_vault_transfers()?;
        for mut vt in vault_transfers {
            match vt.state {
                VaultTransferState::Confirmed | VaultTransferState::Expired => continue,
                VaultTransferState::PendingExport => {
                    // Cold -> Hot refill is considered confirmed once any reserved Cold input has
                    // been spent on L1 (no longer in live UTXO set), or expired past `expiry_epoch_ts`.
                    let spent_on_l1 = !vt.reserved_outpoints.is_empty()
                        && vt
                            .reserved_outpoints
                            .iter()
                            .all(|op| !new_outpoints.contains(op));
                    if spent_on_l1 {
                        vt.state = VaultTransferState::Confirmed;
                        let wtx = self.storage.begin_write()?;
                        FedStorage::write_vault_transfer_in_wtx(&wtx, &vt)?;
                        FedStorage::release_batch_utxo_reservations_in_wtx(&wtx, &vt.transfer_id)?;
                        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                        report.vault_transfers_confirmed += 1;
                    } else if now > vt.expiry_epoch_ts {
                        vt.state = VaultTransferState::Expired;
                        let wtx = self.storage.begin_write()?;
                        FedStorage::write_vault_transfer_in_wtx(&wtx, &vt)?;
                        FedStorage::release_batch_utxo_reservations_in_wtx(&wtx, &vt.transfer_id)?;
                        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                    }
                }
                VaultTransferState::Broadcasting | VaultTransferState::Broadcast => {
                    if let Some(txid) = vt.l1_txid {
                        match self.rpc.get_tx(&txid)? {
                            Some(info) if info.status == "confirmed" => {
                                vt.state = VaultTransferState::Confirmed;
                                let wtx = self.storage.begin_write()?;
                                FedStorage::write_vault_transfer_in_wtx(&wtx, &vt)?;
                                FedStorage::release_batch_utxo_reservations_in_wtx(
                                    &wtx,
                                    &vt.transfer_id,
                                )?;
                                wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                                report.vault_transfers_confirmed += 1;
                            }
                            Some(_) => {
                                if vt.state == VaultTransferState::Broadcasting {
                                    vt.state = VaultTransferState::Broadcast;
                                    let wtx = self.storage.begin_write()?;
                                    FedStorage::write_vault_transfer_in_wtx(&wtx, &vt)?;
                                    wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                                }
                            }
                            None => {
                                if now > vt.expiry_epoch_ts {
                                    vt.state = VaultTransferState::Expired;
                                    let wtx = self.storage.begin_write()?;
                                    FedStorage::write_vault_transfer_in_wtx(&wtx, &vt)?;
                                    FedStorage::release_batch_utxo_reservations_in_wtx(
                                        &wtx,
                                        &vt.transfer_id,
                                    )?;
                                    wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                                } else if let Some(raw) = &vt.raw_tx_bytes {
                                    if let Ok(tx) = Transaction::from_bytes(raw) {
                                        if self.rpc.submit_tx(&tx, false).is_ok()
                                            && vt.state == VaultTransferState::Broadcasting
                                        {
                                            vt.state = VaultTransferState::Broadcast;
                                            let wtx = self.storage.begin_write()?;
                                            FedStorage::write_vault_transfer_in_wtx(&wtx, &vt)?;
                                            wtx.commit()
                                                .map_err(|e| FedError::Storage(e.to_string()))?;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. Track in-flight melt batches (WAL reconciliation, confirmation-gated finalization,
        //    retry/RBF, anti-zombie refund).
        let batches = self.storage.list_melt_batches()?;
        for mut batch in batches {
            match batch.state {
                MeltBatchState::Confirmed | MeltBatchState::Refunded => continue,
                MeltBatchState::Broadcasting => {
                    // C5 WAL reconciliation after a crash or transient RPC failure during submit_tx:
                    match self.rpc.get_tx(&batch.l1_txid)? {
                        Some(info)
                            if info.status == "confirmed" && info.confirmations >= std_confs =>
                        {
                            self.finalize_confirmed_batch(
                                &mut state,
                                &mut batch,
                                info.confirmations,
                            )?;
                            report.batches_confirmed += 1;
                        }
                        Some(info) => {
                            // Tx actually reached the L1 node before crash -> promote to Broadcast!
                            batch.state = MeltBatchState::Broadcast;
                            let wtx = self.storage.begin_write()?;
                            FedStorage::write_melt_batch_in_wtx(&wtx, &batch)?;
                            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                            self.update_batch_confirmations(&batch, info.confirmations)?;
                        }
                        None => {
                            let timed_out = now.saturating_sub(batch.broadcast_epoch_ts)
                                >= self.config.l1_policy.melt_timeout_secs;
                            if timed_out {
                                self.initiate_anti_zombie_invalidation(
                                    &mut guard, &mut state, &mut batch, false,
                                )?;
                                report.batches_invalidating += 1;
                            } else {
                                // Re-broadcast the exact same persisted `raw_tx_bytes`!
                                let tx = batch.decode_tx()?;
                                if self.rpc.submit_tx(&tx, false).is_ok() {
                                    batch.state = MeltBatchState::Broadcast;
                                    batch.last_retry_epoch_ts = now;
                                    let wtx = self.storage.begin_write()?;
                                    FedStorage::write_melt_batch_in_wtx(&wtx, &batch)?;
                                    wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                                    self.update_batch_confirmations(&batch, 0)?;
                                    report.batches_retried += 1;
                                }
                            }
                        }
                    }
                }
                MeltBatchState::Broadcast => {
                    // C5 WAL reconciliation for any interrupted FSS-RBF `bump_tx`:
                    if let Some(pending_txid) = batch.pending_rbf_txid {
                        if self.rpc.get_tx(&pending_txid)?.is_some() {
                            // The pending RBF replacement reached the L1 node -> promote to primary!
                            if let Some(raw) = batch.pending_rbf_raw_tx_bytes.take() {
                                batch.l1_txid = pending_txid;
                                batch.raw_tx_bytes = raw;
                                if let Some(fee) = batch.pending_rbf_fee_grains.take() {
                                    batch.fee_grains = fee;
                                }
                                if let Some(chg) = batch.pending_rbf_change_amount_grains.take() {
                                    batch.change_amount_grains = chg;
                                }
                                batch.change_out_index = batch.pending_rbf_change_out_index.take();
                                batch.rbf_count += 1;
                                batch.last_retry_epoch_ts = now;
                            }
                            batch.pending_rbf_txid = None;
                            let wtx = self.storage.begin_write()?;
                            FedStorage::write_melt_batch_in_wtx(&wtx, &batch)?;
                            for qid in &batch.quote_ids {
                                if let Some(mut m) = self.storage.load_melt(qid)? {
                                    m.l1_txid = Some(batch.l1_txid);
                                    m.rbf_count = batch.rbf_count;
                                    FedStorage::write_melt_in_wtx(&wtx, &m)?;
                                }
                            }
                            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                        } else {
                            // Pending RBF never landed -> clear WAL markers so normal flow resumes.
                            batch.pending_rbf_txid = None;
                            batch.pending_rbf_raw_tx_bytes = None;
                            batch.pending_rbf_fee_grains = None;
                            batch.pending_rbf_change_amount_grains = None;
                            batch.pending_rbf_change_out_index = None;
                            let wtx = self.storage.begin_write()?;
                            FedStorage::write_melt_batch_in_wtx(&wtx, &batch)?;
                            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                        }
                    }

                    let tx_info = self.rpc.get_tx(&batch.l1_txid)?;
                    match tx_info {
                        Some(info)
                            if info.status == "confirmed" && info.confirmations >= std_confs =>
                        {
                            // FINALIZE: PENDING -> SPENT + append held change commitments!
                            self.finalize_confirmed_batch(
                                &mut state,
                                &mut batch,
                                info.confirmations,
                            )?;
                            report.batches_confirmed += 1;
                        }
                        Some(info) => {
                            // Still confirming (< std_confs) or in mempool: update confs, keep nullifiers PENDING!
                            let timed_out = now.saturating_sub(batch.broadcast_epoch_ts)
                                >= self.config.l1_policy.melt_timeout_secs;
                            let has_shrinkable_change = batch.change_amount_grains >= DUST_FLOOR
                                && (batch.change_out_index.is_some()
                                    || batch
                                        .decode_tx()
                                        .ok()
                                        .and_then(|tx| {
                                            find_change_output(&tx, &batch.change_descriptor)
                                        })
                                        .is_some());
                            if info.status == "mempool" && timed_out {
                                self.initiate_anti_zombie_invalidation(
                                    &mut guard, &mut state, &mut batch, true,
                                )?;
                                report.batches_invalidating += 1;
                            } else if info.status == "mempool"
                                && now.saturating_sub(batch.last_retry_epoch_ts)
                                    >= self.config.rbf_retry_interval_secs
                                && has_shrinkable_change
                            {
                                if self.try_rbf_bump_batch(&mut guard, &mut batch, now).is_ok() {
                                    report.batches_rbf_bumped += 1;
                                }
                            } else {
                                self.update_batch_confirmations(&batch, info.confirmations)?;
                            }
                        }
                        None => {
                            // Evicted from mempool or orphaned by an L1 reorg!
                            let timed_out = now.saturating_sub(batch.broadcast_epoch_ts)
                                >= self.config.l1_policy.melt_timeout_secs;
                            if timed_out {
                                self.initiate_anti_zombie_invalidation(
                                    &mut guard, &mut state, &mut batch, false,
                                )?;
                                report.batches_invalidating += 1;
                            } else {
                                // Deterministic retry: re-broadcast canonical tx (or RBF bump if needed).
                                let tx = batch.decode_tx()?;
                                if self.rpc.submit_tx(&tx, false).is_ok() {
                                    batch.last_retry_epoch_ts = now;
                                    let wtx = self.storage.begin_write()?;
                                    FedStorage::write_melt_batch_in_wtx(&wtx, &batch)?;
                                    wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                                    self.update_batch_confirmations(&batch, 0)?;
                                    report.batches_retried += 1;
                                }
                            }
                        }
                    }
                }
                MeltBatchState::Invalidating => {
                    // First check if the original melt tx won the race and confirmed on L1!
                    if let Some(orig_info) = self.rpc.get_tx(&batch.l1_txid)? {
                        if orig_info.status == "confirmed" && orig_info.confirmations >= std_confs {
                            self.finalize_confirmed_batch(
                                &mut state,
                                &mut batch,
                                orig_info.confirmations,
                            )?;
                            report.batches_confirmed += 1;
                            continue;
                        }
                        if orig_info.status == "confirmed" {
                            // Original melt tx is currently mined (< std_confs); update confs and wait
                            // rather than refunding while it might reach standard_confirmations.
                            self.update_batch_confirmations(&batch, orig_info.confirmations)?;
                            continue;
                        }
                    }
                    if let Some(inv_txid) = batch.invalidation_txid {
                        match self.rpc.get_tx(&inv_txid)? {
                            Some(info)
                                if info.status == "confirmed"
                                    && info.confirmations >= std_confs =>
                            {
                                // Anti-zombie self-spend is confirmed >= standard_confirmations:
                                // abandoned melt tx can NEVER confirm -> safe to REFUND!
                                self.finalize_refunded_batch(&mut state, &mut batch)?;
                                report.batches_refunded += 1;
                            }
                            None => {
                                // Re-broadcast anti-zombie sweep if evicted from mempool or failed on initial submit.
                                if let Some(raw) = &batch.invalidation_raw_tx_bytes {
                                    if let Ok(inv_tx) = Transaction::from_bytes(raw) {
                                        let _ = self.rpc.submit_tx(&inv_tx, true);
                                    }
                                }
                            }
                            Some(_) => {
                                // Still waiting for anti-zombie sweep to reach standard_confirmations.
                            }
                        }
                    }
                }
            }
        }

        // 4. H8: Automatically prune any RETIRED Merkle tree past `sunset_unix` with zero pending
        //    nullifiers or in-flight melts targeting it.
        let trees = self.storage.list_all_tree_metas()?;
        for tm in trees {
            if tm.state == TreeState::Retired
                && tm.sunset_unix.is_some_and(|s| state.epoch_timestamp >= s)
                && !self.storage.has_pending_nullifiers_for_tree(tm.tree_id)?
                && self
                    .prune_sunset_tree_locked(&mut state, tm.tree_id)
                    .is_ok()
            {
                report.trees_auto_pruned += 1;
            }
        }

        Ok(report)
    }

    /// Assemble queued `PENDING` / `AWAITING_REFILL` melts (<= 63 payouts + 1 Hot Pool change),
    /// enforce `IsolatedHotSigner` policy & global conservation invariant, co-sign canonical
    /// `TxAuth::Multisig`, and broadcast via `submit_tx`.
    ///
    /// Nullifiers remain strictly in `PENDING_NULLIFIERS_TABLE` until `tick_l1_sync` observes
    /// `>= standard_confirmations`!
    pub fn tick_melt_batch(&self) -> FedResult<MeltBatchReport> {
        // #7: Query local L1 RPC for confirmed active melt batches OFF `self.inner.lock()`.
        let confirmed_txids = self.snapshot_confirmed_batch_txids_off_lock()?;

        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let mut report = MeltBatchReport::default();

        // Refresh available UTXOs from storage.
        let all_utxos = self.storage.list_vault_utxos()?;
        let active_res = self.active_utxo_reservations()?;
        let confirmed_cold_grains: u64 = all_utxos
            .iter()
            .filter(|u| u.tier == VaultTier::ColdReserve)
            .map(|u| u.utxo.output.amount)
            .sum();
        let confirmed_hot_grains: u64 = all_utxos
            .iter()
            .filter(|u| u.tier == VaultTier::HotPayoutPool)
            .map(|u| u.utxo.output.amount)
            .sum();
        let deposit_addrs = self.storage.deposit_addr_hashes()?;
        let mut avail_hot_utxos: Vec<VaultUtxoRecord> = Vec::new();
        for u in &all_utxos {
            if u.tier == VaultTier::HotPayoutPool
                && u.mature
                && u.reserved_by_batch.is_none()
                && !active_res.contains_key(&u.outpoint)
                && !self.is_uncredited_deposit_utxo(&deposit_addrs, u)?
            {
                avail_hot_utxos.push(u.clone());
            }
        }
        avail_hot_utxos.sort_by_key(|u| u.outpoint);

        // Gather queued melts sorted deterministically by quote_id.
        let mut queued: Vec<StoredMeltRecord> = self
            .storage
            .list_all_melts()?
            .into_iter()
            .filter(|m| matches!(m.state, MeltState::Pending | MeltState::AwaitingRefill))
            .collect();
        queued.sort_by(|a, b| a.quote_id.cmp(&b.quote_id));

        if queued.is_empty() {
            // If no melts are queued, check if Hot Pool balance exceeds cap -> sweep surplus to Cold!
            report.surplus_sweep_txid = self.maybe_sweep_hot_surplus(
                &mut guard,
                &mut state,
                &avail_hot_utxos,
                confirmed_hot_grains,
            )?;
            return Ok(report);
        }

        let batch_melts: Vec<StoredMeltRecord> =
            queued.into_iter().take(MAX_MELTS_PER_BATCH).collect();
        let total_payout: u64 = batch_melts
            .iter()
            .try_fold(0u64, |acc, m| acc.checked_add(m.payout_amount_grains))
            .ok_or_else(|| FedError::InvalidRequest("batch payout overflow".into()))?;
        let total_fee_reserve: u64 = batch_melts
            .iter()
            .try_fold(0u64, |acc, m| acc.checked_add(m.fee_reserve_grains))
            .ok_or_else(|| FedError::InvalidRequest("batch fee reserve overflow".into()))?;

        // Select deterministic Hot Pool inputs covering exact `total_payout + fee_to_pay` (M5).
        let mut selected_inputs = Vec::new();
        let mut selected_sum = 0u64;
        let mut required_fee = self.config.hot_signer_policy.min_tx_fee_grains;
        for u in &avail_hot_utxos {
            selected_inputs.push(u.clone());
            selected_sum = selected_sum.saturating_add(u.utxo.output.amount);
            required_fee = crate::vault::estimate_multisig_tx_fee(
                selected_inputs.len(),
                batch_melts.len() + 1,
                self.config.threshold,
                self.config.guardians.len() as u8,
                &self.config.hot_signer_policy,
            )
            .min(total_fee_reserve.max(self.config.hot_signer_policy.min_tx_fee_grains));
            if selected_sum >= total_payout.saturating_add(required_fee) {
                break;
            }
        }
        let min_needed = total_payout.saturating_add(required_fee);
        if selected_inputs.is_empty() || selected_sum < min_needed {
            // Insufficient Hot Pool liquidity: mark queued melts AWAITING_REFILL.
            let wtx = self.storage.begin_write()?;
            for mut m in batch_melts {
                m.state = MeltState::AwaitingRefill;
                FedStorage::write_melt_in_wtx(&wtx, &m)?;
                report.melts_awaiting_refill += 1;
            }
            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
            return Ok(report);
        }

        // Verify every melt's nullifiers are genuinely locked in PENDING_NULLIFIERS_TABLE.
        let mut approved = Vec::with_capacity(batch_melts.len());
        let mut any_immediate = false;
        for m in &batch_melts {
            if m.speed == MeltSpeed::Immediate {
                any_immediate = true;
            }
            let in_tree = m.in_tree_id.ok_or_else(|| {
                FedError::PolicyViolation(format!("melt {} missing in_tree_id", m.quote_id))
            })?;
            let locked = self.storage.all_nullifiers_pending_for_quote(
                in_tree,
                &m.nullifiers,
                &m.quote_id,
            )?;
            approved.push(ApprovedMeltPayout {
                quote_id: m.quote_id.clone(),
                recipient_addr_version: m.recipient_addr_version,
                recipient_addr_hash: m.recipient_addr_hash,
                payout_amount_grains: m.payout_amount_grains,
                fee_reserve_grains: m.fee_reserve_grains,
                bind_digest: m.bind_digest,
                nullifiers_locked: locked,
            });
        }

        // C2 + H1: Always return melt batch change to reserved Hot Payout Pool index 0
        // (strictly decoupled from user deposit quotes starting at index 1).
        let change_addr = guard
            .vault_keys
            .derive_address(VaultTier::HotPayoutPool, 0)?;

        let inflight_mined_melt_liabilities_grains =
            self.inflight_mined_melt_liabilities_with_confirmed(&all_utxos, &confirmed_txids)?;
        let conservation = ConservationInputs {
            confirmed_cold_utxos_grains: confirmed_cold_grains,
            confirmed_hot_utxos_grains: confirmed_hot_grains,
            total_minted_grains: state.total_minted_grains,
            total_confirmed_melted_grains: state.total_confirmed_melted_grains,
            total_swap_fees_grains: state.total_swap_fees_grains,
            inflight_mined_melt_liabilities_grains,
        };

        let EngineMutable {
            ref vault_keys,
            ref mut hot_signer,
            ..
        } = *guard;

        let signed = match hot_signer.authorize_and_sign_melt_batch(
            state.epoch_timestamp,
            conservation,
            &approved,
            &selected_inputs,
            &change_addr,
            vault_keys,
        ) {
            Ok(s) => s,
            Err(e) => {
                // Persist tripped circuit breaker state immediately on policy/conservation failure!
                let wtx = self.storage.begin_write()?;
                FedStorage::write_hot_signer_in_wtx(&wtx, hot_signer)?;
                wtx.commit()
                    .map_err(|err| FedError::Storage(err.to_string()))?;
                return Err(e);
            }
        };

        // C5 WAL Persist-Before-Broadcast: durably commit `Broadcasting` + UTXO reservations +
        // signed `raw_tx_bytes` + `l1_txid` to `redb` BEFORE calling `self.rpc.submit_tx`!
        let batch_seq = state.next_batch_seq;
        state.next_batch_seq += 1;
        let batch_id = format!("mb_{batch_seq:016x}");

        let change_out_index =
            find_change_output(&signed.tx, &signed.change_descriptor).map(|(idx, _)| idx as u32);
        let input_derivation_indices: Vec<u32> =
            selected_inputs.iter().map(|u| u.derivation_index).collect();
        let mut stored_batch = StoredMeltBatch {
            batch_id: batch_id.clone(),
            quote_ids: batch_melts.iter().map(|m| m.quote_id.clone()).collect(),
            state: MeltBatchState::Broadcasting,
            l1_txid: signed.txid,
            raw_tx_bytes: signed.tx.to_bytes(),
            spent_inputs: signed.spent_inputs,
            input_derivation_indices,
            input_descriptors: signed.input_descriptors,
            change_descriptor: signed.change_descriptor,
            change_derivation_index: signed.change_derivation_index,
            change_amount_grains: signed.change_amount_grains,
            change_out_index,
            fee_grains: signed.fee_grains,
            rbf_count: 0,
            broadcast_epoch_ts: state.epoch_timestamp,
            last_retry_epoch_ts: state.epoch_timestamp,
            pending_rbf_txid: None,
            pending_rbf_raw_tx_bytes: None,
            pending_rbf_fee_grains: None,
            pending_rbf_change_amount_grains: None,
            pending_rbf_change_out_index: None,
            invalidation_txid: None,
            invalidation_raw_tx_bytes: None,
            invalidation_reserved_outpoints: Vec::new(),
        };

        let wtx = self.storage.begin_write()?;
        FedStorage::write_melt_batch_in_wtx(&wtx, &stored_batch)?;
        for mut u in selected_inputs {
            u.reserved_by_batch = Some(batch_id.clone());
            FedStorage::write_vault_utxo_in_wtx(&wtx, &u)?;
        }
        for mut m in batch_melts {
            m.state = MeltState::Broadcast;
            m.batch_id = Some(batch_id.clone());
            m.l1_txid = Some(signed.txid);
            m.confirmations = 0;
            FedStorage::write_melt_in_wtx(&wtx, &m)?;
            report.melts_broadcast += 1;
        }
        FedStorage::write_hot_signer_in_wtx(&wtx, hot_signer)?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        // Now broadcast signed canonical TxAuth::Multisig transaction to Scruple L1 node.
        // If `submit_tx` fails or the process crashes here, `tick_l1_sync` reconciles `Broadcasting`
        // via `get_tx` / re-broadcast of the exact persisted `raw_tx_bytes` without stranding funds!
        self.rpc.submit_tx(&signed.tx, any_immediate)?;

        stored_batch.state = MeltBatchState::Broadcast;
        let wtx2 = self.storage.begin_write()?;
        FedStorage::write_melt_batch_in_wtx(&wtx2, &stored_batch)?;
        wtx2.commit()
            .map_err(|e| FedError::Storage(e.to_string()))?;

        report.batch_id = Some(batch_id);
        report.l1_txid = Some(signed.txid);
        report.total_payout_grains = signed.total_payout_grains;
        report.fee_grains = signed.fee_grains;
        Ok(report)
    }

    // -----------------------------------------------------------------------
    // 7. Consensus Clock, Tree Rotation, Sunset Pruning, Refill & Governance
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
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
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
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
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
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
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

    fn prune_sunset_tree_locked(
        &self,
        state: &mut StoredFederationState,
        tree_id: u32,
    ) -> FedResult<PrunedTreeSnapshot> {
        let mut meta = self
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
        if state.epoch_timestamp < sunset {
            return Err(FedError::PolicyViolation(format!(
                "cannot prune tree {tree_id} before sunset_unix {sunset} (current epoch_timestamp {})",
                state.epoch_timestamp
            )));
        }
        if self.storage.has_pending_nullifiers_for_tree(tree_id)? {
            return Err(FedError::Conflict(format!(
                "tree {tree_id} still has pending melt nullifiers"
            )));
        }

        let final_root = meta.final_root.unwrap_or(meta.current_root);
        let wtx = self.storage.begin_write()?;
        if FedStorage::has_inflight_melts_targeting_tree_in_wtx(&wtx, tree_id)? {
            return Err(FedError::Conflict(format!(
                "tree {tree_id} still has in-flight melts targeting it"
            )));
        }
        let (pruned_nodes, pruned_nfs, pruned_hints, nf_digest) =
            FedStorage::prune_tree_partitions_in_wtx(&wtx, tree_id)?;

        meta.state = TreeState::Pruned;
        meta.rolling_roots.clear();
        state.epoch_id += 1;
        let att = EpochAttestation {
            federation_id: self.federation_id,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            tree_id,
            leaf_count: meta.leaf_count,
            anchor_root: final_root,
        };
        let guardian_sigs = self.quorum.attest_epoch(&att)?;
        FedStorage::write_tree_meta(&wtx, &meta)?;
        FedStorage::write_fed_state(&wtx, state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        Ok(PrunedTreeSnapshot {
            tree_id,
            final_root,
            leaf_count: meta.leaf_count,
            pruned_merkle_nodes: pruned_nodes,
            pruned_spent_nullifiers: pruned_nfs,
            pruned_recovery_hints: pruned_hints,
            spent_nullifiers_digest: nf_digest,
            pruned_at_epoch: state.epoch_id,
            guardian_sigs,
        })
    }

    /// Export an air-gapped Cold Reserve -> Hot Payout Pool refill transaction (`PartialTx` JSON +
    /// `xslms1:p:` QR code matching Scruple's `multisig_qr` workflow), durably reserving the
    /// selected Cold UTXOs in `VAULT_UTXOS_TABLE` so duplicate refill exports cannot collide (H7).
    pub fn export_cold_refill(&self, refill_amount_grains: u64) -> FedResult<ColdRefillExport> {
        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let utxos = self.storage.list_vault_utxos()?;
        // C2 + H1: Use reserved index 0 for internal Cold <-> Hot refill destinations so refills
        // never exhaust deposit HD slots or collide with user deposit quote addresses.
        let hot_target = guard
            .vault_keys
            .derive_address(VaultTier::HotPayoutPool, 0)?;
        let cold_change = guard.vault_keys.derive_address(VaultTier::ColdReserve, 0)?;

        let export = export_cold_to_hot_refill(
            self.config.network,
            &utxos,
            &hot_target,
            &cold_change,
            refill_amount_grains,
            &guard.vault_keys,
            &self.config.hot_signer_policy,
        )?;

        let seq = state.next_batch_seq;
        state.next_batch_seq += 1;
        let transfer_id = format!("vt_refill_{seq:016x}");
        let reserved_outpoints: Vec<OutPoint> = export
            .partial_tx
            .spent_inputs
            .iter()
            .map(|i| i.outpoint)
            .collect();
        let transfer = StoredVaultTransfer {
            transfer_id: transfer_id.clone(),
            kind: VaultTransferKind::ColdToHotRefill,
            state: VaultTransferState::PendingExport,
            l1_txid: Some(export.partial_tx.unsigned_tx().txid()),
            raw_tx_bytes: None,
            reserved_outpoints: reserved_outpoints.clone(),
            amount_grains: export.refill_amount_grains,
            fee_grains: export.fee_grains,
            created_epoch_ts: state.epoch_timestamp,
            expiry_epoch_ts: state.epoch_timestamp.saturating_add(86_400),
        };

        let wtx = self.storage.begin_write()?;
        FedStorage::write_vault_transfer_in_wtx(&wtx, &transfer)?;
        for mut rec in utxos {
            if reserved_outpoints.contains(&rec.outpoint) {
                rec.reserved_by_batch = Some(transfer_id.clone());
                FedStorage::write_vault_utxo_in_wtx(&wtx, &rec)?;
            }
        }
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        Ok(export)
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
        if target_fed_id == self.federation_id {
            return Err(FedError::InvalidRequest(
                "migration_target_fed_id cannot equal current federation_id".into(),
            ));
        }
        if self.config.network == Network::Mainnet {
            let min_deadline = state
                .epoch_timestamp
                .saturating_add(MIN_MAINNET_MIGRATION_GRACE_SECS);
            if migration_deadline_unix < min_deadline {
                return Err(FedError::PolicyViolation(
                    "Mainnet guardian rotation requires >= 90-day migration grace period".into(),
                ));
            }
        }
        state.status = FederationStatus::Migrating;
        state.migration_target_fed_id = Some(target_fed_id);
        state.migration_deadline_unix = Some(migration_deadline_unix);
        let wtx = self.storage.begin_write()?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Return a real-time solvency & circuit-breaker audit snapshot.
    pub fn solvency_snapshot(&self) -> FedResult<SolvencySnapshot> {
        let confirmed_txids = self.snapshot_confirmed_batch_txids_off_lock()?;
        let guard = self.inner.lock().unwrap();
        let state = self.load_state()?;
        let utxos = self.storage.list_vault_utxos()?;
        let inflight_liabilities =
            self.inflight_mined_melt_liabilities_with_confirmed(&utxos, &confirmed_txids)?;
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
        let confirmed_txids = self.snapshot_confirmed_batch_txids_off_lock()?;
        let guard = self.inner.lock().unwrap();
        let state = self.load_state()?;
        let utxos = self.storage.list_vault_utxos()?;
        let inflight_liabilities =
            self.inflight_mined_melt_liabilities_with_confirmed(&utxos, &confirmed_txids)?;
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
            match rec.tier {
                VaultTier::ColdReserve => {
                    let agg = cold_totals.entry(address).or_insert((0, 0));
                    agg.0 = agg.0.saturating_add(rec.utxo.output.amount);
                    agg.1 += 1;
                    cold_utxos.push(entry);
                }
                VaultTier::HotPayoutPool => {
                    let agg = hot_totals.entry(address).or_insert((0, 0));
                    agg.0 = agg.0.saturating_add(rec.utxo.output.amount);
                    agg.1 += 1;
                    hot_utxos.push(entry);
                }
            }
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
        let confirmed_cold_utxos_grains: u64 = utxos
            .iter()
            .filter(|u| u.tier == VaultTier::ColdReserve)
            .map(|u| u.utxo.output.amount)
            .sum();
        let confirmed_hot_utxos_grains: u64 = utxos
            .iter()
            .filter(|u| u.tier == VaultTier::HotPayoutPool)
            .map(|u| u.utxo.output.amount)
            .sum();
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
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Operator reset after investigating a double-spend or fast-confirmation L1 reorg alert,
    /// re-enabling configured `fast_confirmations` (H8).
    pub fn reset_fast_confirmations_pause(&self) -> FedResult<()> {
        let _guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        state.fast_confirmations_paused = false;
        let wtx = self.storage.begin_write()?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // 8. v0.2 Distributed Multi-Server 2-Phase BFT Consensus & Partial Multisig
    // -----------------------------------------------------------------------

    /// Return this guardian's persisted distributed BFT replica state (`BFT_LOCK_TABLE`),
    /// defaulting to deterministic genesis if the database was initialized prior to v0.2.
    pub fn bft_replica_state(&self) -> FedResult<BftReplicaState> {
        Ok(self
            .storage
            .load_bft_replica_state()?
            .unwrap_or_else(|| BftReplicaState::genesis(&self.federation_id)))
    }

    /// Deterministic round-robin BFT leader for `(epoch_seq, view)` over sorted guardian IDs.
    pub fn expected_leader(&self, epoch_seq: u64, view: u64) -> u8 {
        let ids = self.quorum.sorted_guardian_ids();
        let idx = (epoch_seq.wrapping_add(view) as usize) % ids.len();
        ids[idx]
    }

    /// Sign a local wall-clock timestamp sample with this guardian's ML-DSA-65 BFT key bound to
    /// the next BFT `epoch_seq = current_epoch_seq + 1` (preventing cross-epoch replay!).
    pub fn sign_local_clock_sample(&self, timestamp_unix: u64) -> FedResult<(u8, u64, Vec<u8>)> {
        let next_seq = self.bft_replica_state()?.current_epoch_seq + 1;
        self.sign_local_clock_sample_for_epoch(next_seq, timestamp_unix)
    }

    /// Sign a local wall-clock timestamp sample bound to an explicit `epoch_seq`.
    pub fn sign_local_clock_sample_for_epoch(
        &self,
        epoch_seq: u64,
        timestamp_unix: u64,
    ) -> FedResult<(u8, u64, Vec<u8>)> {
        let local_id = self
            .quorum
            .local_guardian_id()
            .ok_or_else(|| FedError::Quorum("no local ML-DSA-65 BFT keypair configured".into()))?;
        let digest = clock_sample_digest(&self.federation_id, epoch_seq, local_id, timestamp_unix);
        let sig = self.quorum.sign_local_digest(&digest)?;
        Ok((local_id, timestamp_unix, sig.signature))
    }

    /// Return all active in-flight melt batches (`Broadcasting | Broadcast | Invalidating`) in
    /// `O(active)` time directly from `VAULT_UTXOS_TABLE` (avoiding `O(E)` `BFT_LOG_TABLE` scans).
    pub fn list_active_melt_batches(&self) -> FedResult<Vec<StoredMeltBatch>> {
        Ok(self
            .storage
            .list_melt_batches()?
            .into_iter()
            .filter(|b| {
                matches!(
                    b.state,
                    MeltBatchState::Broadcasting
                        | MeltBatchState::Broadcast
                        | MeltBatchState::Invalidating
                )
            })
            .collect())
    }

    /// Sync local `VAULT_UTXOS_TABLE` from this guardian's own Scruple L1 full node AND refresh
    /// non-authoritative local confirmation progress (`SeenMempool`, `confirmations`, `l1_txid`)
    /// on pending/monitored mint quotes in `FED_DEPOSITS_TABLE` (WITHOUT ever setting `Paid` or
    /// `credited_grains`, which remain strictly BFT-quorum-gated via `BftAction::ConfirmDeposit`).
    ///
    /// Releases `self.inner` during synchronous L1 RPC calls so public reads and BFT voting are
    /// never stalled by slow L1 I/O. Returns `(cold_balance, hot_balance)`.
    pub fn sync_vault_utxos_from_l1(&self) -> FedResult<(u64, u64)> {
        let tracked_hashes = {
            let guard = self.inner.lock().unwrap();
            guard.vault_keys.tracked_addr_hashes(None)
        };
        let tip_height = self.rpc.info()?.height;
        let l1_utxos = self.fetch_batched_utxos(&tracked_hashes)?;

        let guard = self.inner.lock().unwrap();
        let state = self.load_state()?;
        let existing_utxos = self.storage.list_vault_utxos()?;
        // C5: Authoritatively preserve reservations from active melt batches & vault transfers
        // so L1 reorgs can never drop a reservation after a confirming spend briefly removes it.
        let active_reservations = self.active_utxo_reservations()?;

        let mut cold_balance = 0u64;
        let mut hot_balance = 0u64;
        let mut synced_utxos = Vec::with_capacity(l1_utxos.len());
        let mut new_outpoints = BTreeSet::new();
        // Track `(min_confirmations, deepest_height, primary_txid)` per vault `addr_hash` for
        // O(1) intermediate confirmation tracking on pending deposit quotes.
        let mut confirmed_by_addr: BTreeMap<Hash32, (u64, u64, Hash32)> = BTreeMap::new();
        for su in l1_utxos {
            if let Some(derived) = guard.vault_keys.lookup_by_hash(&su.utxo.output.addr_hash) {
                let reserved = active_reservations.get(&su.outpoint).cloned();
                match derived.tier {
                    VaultTier::ColdReserve => {
                        cold_balance = cold_balance.saturating_add(su.utxo.output.amount);
                    }
                    VaultTier::HotPayoutPool => {
                        hot_balance = hot_balance.saturating_add(su.utxo.output.amount);
                    }
                }
                let confs = tip_height
                    .saturating_sub(su.outpoint.height)
                    .saturating_add(1);
                confirmed_by_addr
                    .entry(su.utxo.output.addr_hash)
                    .and_modify(|(min_c, best_h, best_txid)| {
                        *min_c = (*min_c).min(confs);
                        if su.outpoint.height < *best_h {
                            *best_h = su.outpoint.height;
                            *best_txid = su.utxo.txid;
                        }
                    })
                    .or_insert((confs, su.outpoint.height, su.utxo.txid));
                new_outpoints.insert(su.outpoint);
                synced_utxos.push(VaultUtxoRecord {
                    tier: derived.tier,
                    derivation_index: derived.index,
                    outpoint: su.outpoint,
                    utxo: su.utxo,
                    mature: su.mature,
                    reserved_by_batch: reserved,
                });
            }
        }

        let deposits = self.storage.list_all_deposits()?;
        let mut deposit_updates = Vec::new();
        for mut q in deposits {
            if !matches!(
                q.state,
                MintQuoteState::Unpaid | MintQuoteState::SeenMempool | MintQuoteState::Expired
            ) || state.epoch_timestamp > q.monitor_until_unix
            {
                continue;
            }
            let prev = (q.state, q.confirmations, q.l1_txid);
            if let Some(&(confs, _h, txid)) = confirmed_by_addr.get(&q.addr_hash) {
                q.l1_txid = Some(txid);
                q.confirmations = confs;
                if q.state == MintQuoteState::Unpaid {
                    q.state = MintQuoteState::SeenMempool;
                }
            } else if q.confirmations > 0 {
                // Reorg evicted previously-seen confirmed deposit from live UTXO set.
                q.confirmations = 0;
            }
            if (q.state, q.confirmations, q.l1_txid) != prev {
                deposit_updates.push(q);
            }
        }

        let wtx = self.storage.begin_write()?;
        for old in &existing_utxos {
            if !new_outpoints.contains(&old.outpoint) {
                FedStorage::remove_vault_utxo_in_wtx(&wtx, &old.outpoint)?;
            }
        }
        for rec in &synced_utxos {
            FedStorage::write_vault_utxo_in_wtx(&wtx, rec)?;
        }
        for q in &deposit_updates {
            FedStorage::write_deposit_in_wtx(&wtx, q)?;
        }
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok((cold_balance, hot_balance))
    }

    /// Construct a deterministic `BftAction::CreateMintQuote` for BFT proposal WITHOUT mutating
    /// local storage (intended for the round leader before calling [`Self::build_proposal`]).
    pub fn build_create_mint_quote_action(&self, req: &MintQuoteRequest) -> FedResult<BftAction> {
        let mut guard = self.inner.lock().unwrap();
        let state = self.load_state()?;
        if state.status == FederationStatus::Migrating {
            return Err(FedError::FederationMigrating);
        }
        if req.amount_grains < self.config.limits.min_mint_grains
            || req.amount_grains > self.config.limits.max_mint_grains
        {
            return Err(FedError::InvalidRequest(format!(
                "mint amount {} outside bounds {}..={}",
                req.amount_grains,
                self.config.limits.min_mint_grains,
                self.config.limits.max_mint_grains
            )));
        }
        if self.config.max_active_unpaid_mint_quotes > 0 {
            let active_unpaid = self
                .storage
                .count_active_unpaid_deposits(state.epoch_timestamp)?;
            if active_unpaid >= self.config.max_active_unpaid_mint_quotes {
                return Err(FedError::PolicyViolation(format!(
                    "active unpaid mint quote cap reached ({active_unpaid}/{})",
                    self.config.max_active_unpaid_mint_quotes
                )));
            }
        }
        let utxos = self.storage.list_vault_utxos()?;
        let hot_balance: u64 = utxos
            .iter()
            .filter(|u| u.tier == VaultTier::HotPayoutPool)
            .map(|u| u.utxo.output.amount)
            .sum();
        let tier = guard.vault_keys.select_deposit_tier(
            hot_balance,
            req.amount_grains,
            &self.config.hot_signer_policy,
            state.next_cold_index.max(1),
        )?;
        let deposit_index = match tier {
            VaultTier::ColdReserve => state.next_cold_index.max(1),
            VaultTier::HotPayoutPool => state.next_hot_index.max(1),
        };
        let derived = guard.vault_keys.derive_address(tier, deposit_index)?;
        if self
            .storage
            .has_deposit_with_addr_hash(&derived.addr_hash)?
        {
            return Err(FedError::Conflict(format!(
                "vault address {} at ({tier:?}, {deposit_index}) already assigned to a deposit quote",
                derived.address
            )));
        }
        let quote_id = format!("mq_{:016x}", state.next_quote_seq);
        let created_unix = state.epoch_timestamp;
        let expiry_unix = created_unix.saturating_add(self.config.mint_quote_ttl_secs);
        let monitor_until_unix =
            expiry_unix.saturating_add(self.config.l1_policy.late_deposit_monitor_secs);

        Ok(BftAction::CreateMintQuote {
            quote_id,
            deposit_index,
            amount_grains: req.amount_grains,
            created_unix,
            expiry_unix,
            monitor_until_unix,
            is_hot_address: tier == VaultTier::HotPayoutPool,
            address: derived.address,
        })
    }

    /// Construct a deterministic `BftAction::CreateMeltQuote` for BFT proposal WITHOUT mutating
    /// local storage.
    pub fn build_create_melt_quote_action(&self, req: MeltQuoteRequest) -> FedResult<BftAction> {
        let _ = parse_bech32m_for_network(&req.address, self.config.network)?;
        if req.amount_grains < self.config.limits.min_melt_grains.max(DUST_FLOOR)
            || req.amount_grains > self.config.limits.max_melt_grains
        {
            return Err(FedError::InvalidRequest(format!(
                "melt amount {} outside bounds {}..={}",
                req.amount_grains,
                self.config.limits.min_melt_grains.max(DUST_FLOOR),
                self.config.limits.max_melt_grains
            )));
        }
        let _guard = self.inner.lock().unwrap();
        let state = self.load_state()?;
        if self.config.max_active_unpaid_melt_quotes > 0 {
            let active_unpaid = self
                .storage
                .count_active_unpaid_melts(state.epoch_timestamp)?;
            if active_unpaid >= self.config.max_active_unpaid_melt_quotes {
                return Err(FedError::PolicyViolation(format!(
                    "active unpaid melt quote cap reached ({active_unpaid}/{})",
                    self.config.max_active_unpaid_melt_quotes
                )));
            }
        }
        let quote_id = format!("mlq_{:016x}", state.next_quote_seq);
        let fee_reserve_grains = match req.speed {
            MeltSpeed::Batched => self.config.fees.min_melt_fee_reserve_grains,
            MeltSpeed::Immediate => self
                .config
                .fees
                .min_melt_fee_reserve_grains
                .saturating_mul(2),
        };
        let created_unix = state.epoch_timestamp;
        let expiry_unix = created_unix.saturating_add(self.config.melt_quote_ttl_secs);
        Ok(BftAction::CreateMeltQuote {
            quote_id,
            req,
            fee_reserve_grains,
            created_unix,
            expiry_unix,
        })
    }

    /// Construct a deterministic `BftAction::ProposeMeltBatch` from queued `Pending | AwaitingRefill`
    /// melts and unreserved mature Hot Pool UTXOs WITHOUT signing or mutating local storage.
    /// Returns `Ok(None)` if no melts are queued or Hot Pool liquidity is insufficient.
    pub fn build_melt_batch_proposal_action(&self) -> FedResult<Option<BftAction>> {
        let mut guard = self.inner.lock().unwrap();
        let state = self.load_state()?;

        let all_utxos = self.storage.list_vault_utxos()?;
        let active_res = self.active_utxo_reservations()?;
        let deposit_addrs = self.storage.deposit_addr_hashes()?;
        let mut avail_hot_utxos: Vec<VaultUtxoRecord> = Vec::new();
        for u in &all_utxos {
            if u.tier == VaultTier::HotPayoutPool
                && u.mature
                && u.reserved_by_batch.is_none()
                && !active_res.contains_key(&u.outpoint)
                && !self.is_uncredited_deposit_utxo(&deposit_addrs, u)?
            {
                avail_hot_utxos.push(u.clone());
            }
        }
        avail_hot_utxos.sort_by_key(|u| u.outpoint);

        let mut queued: Vec<StoredMeltRecord> = self
            .storage
            .list_all_melts()?
            .into_iter()
            .filter(|m| {
                matches!(m.state, MeltState::Pending | MeltState::AwaitingRefill)
                    && m.batch_id.is_none()
            })
            .collect();
        queued.sort_by(|a, b| a.quote_id.cmp(&b.quote_id));
        if queued.is_empty() {
            return Ok(None);
        }

        let batch_melts: Vec<StoredMeltRecord> =
            queued.into_iter().take(MAX_MELTS_PER_BATCH).collect();
        let total_payout: u64 = batch_melts
            .iter()
            .try_fold(0u64, |acc, m| acc.checked_add(m.payout_amount_grains))
            .ok_or_else(|| FedError::InvalidRequest("batch payout overflow".into()))?;
        let total_fee_reserve: u64 = batch_melts
            .iter()
            .try_fold(0u64, |acc, m| acc.checked_add(m.fee_reserve_grains))
            .ok_or_else(|| FedError::InvalidRequest("batch fee reserve overflow".into()))?;

        let mut selected_inputs = Vec::new();
        let mut selected_sum = 0u64;
        let mut fee_to_pay = self.config.hot_signer_policy.min_tx_fee_grains;
        for u in &avail_hot_utxos {
            selected_inputs.push(u.clone());
            selected_sum = selected_sum.saturating_add(u.utxo.output.amount);
            fee_to_pay = crate::vault::estimate_multisig_tx_fee(
                selected_inputs.len(),
                batch_melts.len() + 1,
                self.config.threshold,
                self.config.guardians.len() as u8,
                &self.config.hot_signer_policy,
            )
            .min(total_fee_reserve.max(self.config.hot_signer_policy.min_tx_fee_grains));
            if selected_sum >= total_payout.saturating_add(fee_to_pay) {
                break;
            }
        }
        let min_needed = total_payout.saturating_add(fee_to_pay);
        if selected_inputs.is_empty() || selected_sum < min_needed {
            return Ok(None);
        }

        // C2 + H1: Always return melt batch change to reserved Hot Payout Pool index 0.
        let change_addr = guard
            .vault_keys
            .derive_address(VaultTier::HotPayoutPool, 0)?;

        let mut outputs: Vec<Output> = batch_melts
            .iter()
            .map(|m| {
                Output::new(
                    m.recipient_addr_version,
                    m.recipient_addr_hash,
                    m.payout_amount_grains,
                )
            })
            .collect();
        let raw_change = selected_sum - min_needed;
        let change_amount_grains = if raw_change >= DUST_FLOOR {
            outputs.push(Output::new_v2(change_addr.addr_hash, raw_change));
            raw_change
        } else {
            0
        };
        // C4: Canonically sort L1 outputs BEFORE building unsigned_tx and compute change_out_index post-sort!
        outputs.sort();
        let change_out_index = if change_amount_grains >= DUST_FLOOR {
            let change_out = Output::new_v2(change_addr.addr_hash, change_amount_grains);
            outputs
                .iter()
                .position(|o| o == &change_out)
                .map(|idx| idx as u32)
        } else {
            None
        };
        let fee_grains = selected_sum - total_payout - change_amount_grains;

        let mut inputs: Vec<PartialInput> = selected_inputs
            .iter()
            .map(|u| PartialInput {
                outpoint: u.outpoint,
                utxo: u.utxo.clone(),
            })
            .collect();
        // C4: Sort L1 inputs strictly ascending by OutPoint before building unsigned_tx.
        inputs.sort_by_key(|i| i.outpoint);
        let unsigned_tx = Transaction {
            inputs: inputs.iter().map(|i| i.outpoint).collect(),
            outputs: outputs.clone(),
            auth: Vec::new(),
            coinbase_height: None,
        };
        let l1_txid = unsigned_tx.txid();
        let unsigned_tx_bytes = unsigned_tx.to_bytes();
        let batch_id = format!("mb_{:016x}", state.next_batch_seq);

        Ok(Some(BftAction::ProposeMeltBatch {
            batch_id,
            melt_quote_ids: batch_melts.into_iter().map(|m| m.quote_id).collect(),
            inputs,
            outputs,
            fee_grains,
            change_amount_grains,
            change_out_index,
            unsigned_tx_bytes,
            l1_txid,
        }))
    }

    /// Construct a deterministic `BftAction::ProposeAntiZombieSweep` for a timed-out melt batch
    /// (`Broadcasting | Broadcast`), spending `batch.spent_inputs[0]` (plus extra unreserved Hot
    /// Pool UTXOs only if the first input alone cannot cover `fee + DUST_FLOOR`) back to a fresh
    /// Hot Payout Pool `xsl2:` address. Returns `Ok(None)` if the batch is not eligible or timed out.
    pub fn build_anti_zombie_proposal_action(
        &self,
        batch_id: &str,
        unconfirmed_observations: Vec<TxConfirmObservation>,
    ) -> FedResult<Option<BftAction>> {
        let mut guard = self.inner.lock().unwrap();
        let Some(batch) = self.storage.load_melt_batch(batch_id)? else {
            return Ok(None);
        };
        if !matches!(
            batch.state,
            MeltBatchState::Broadcasting | MeltBatchState::Broadcast
        ) {
            return Ok(None);
        }
        let Some(first_inp) = batch.spent_inputs.first() else {
            return Ok(None);
        };

        let mut inputs = vec![first_inp.clone()];
        let mut total_in = first_inp.utxo.output.amount;
        let mut est_fee = crate::vault::estimate_multisig_tx_fee(
            inputs.len(),
            1,
            self.config.threshold,
            self.config.guardians.len() as u8,
            &self.config.hot_signer_policy,
        )
        .max(self.config.hot_signer_policy.min_tx_fee_grains);

        if total_in < est_fee.saturating_add(DUST_FLOOR) {
            let active_res = self.active_utxo_reservations()?;
            let deposit_addrs = self.storage.deposit_addr_hashes()?;
            let mut extras: Vec<VaultUtxoRecord> = Vec::new();
            for u in self.storage.list_vault_utxos()? {
                if u.tier == VaultTier::HotPayoutPool
                    && u.mature
                    && u.reserved_by_batch.is_none()
                    && !active_res.contains_key(&u.outpoint)
                    && u.outpoint != first_inp.outpoint
                    && !self.is_uncredited_deposit_utxo(&deposit_addrs, &u)?
                {
                    extras.push(u);
                }
            }
            extras.sort_by_key(|u| u.outpoint);
            for u in extras {
                total_in = total_in.saturating_add(u.utxo.output.amount);
                inputs.push(PartialInput {
                    outpoint: u.outpoint,
                    utxo: u.utxo,
                });
                est_fee = crate::vault::estimate_multisig_tx_fee(
                    inputs.len(),
                    1,
                    self.config.threshold,
                    self.config.guardians.len() as u8,
                    &self.config.hot_signer_policy,
                )
                .max(self.config.hot_signer_policy.min_tx_fee_grains);
                if total_in >= est_fee.saturating_add(DUST_FLOOR) {
                    break;
                }
            }
        }
        if total_in < est_fee.saturating_add(DUST_FLOOR) {
            return Ok(None);
        }

        // C4: Sort anti-zombie sweep inputs strictly ascending by OutPoint for Scruple L1 validity.
        inputs.sort_by_key(|i| i.outpoint);
        // C2 + H1: Always sweep back to reserved Hot Payout Pool index 0.
        let sweep_dest = guard
            .vault_keys
            .derive_address(VaultTier::HotPayoutPool, 0)?;
        let outputs = vec![Output::new_v2(sweep_dest.addr_hash, total_in - est_fee)];
        let unsigned_tx = Transaction {
            inputs: inputs.iter().map(|i| i.outpoint).collect(),
            outputs: outputs.clone(),
            auth: Vec::new(),
            coinbase_height: None,
        };
        let invalidation_txid = unsigned_tx.txid();
        let unsigned_tx_bytes = unsigned_tx.to_bytes();

        Ok(Some(BftAction::ProposeAntiZombieSweep {
            batch_id: batch_id.to_string(),
            invalidation_txid,
            inputs,
            outputs,
            fee_grains: est_fee,
            unsigned_tx_bytes,
            unconfirmed_observations,
        }))
    }

    /// Build and sign a Phase-1 [`BftProposal`] as the deterministic round-robin leader for
    /// `(current_epoch_seq + 1, view)`.
    pub fn build_proposal(
        &self,
        view: u64,
        epoch_timestamp: u64,
        action: BftAction,
    ) -> FedResult<BftProposal> {
        self.build_proposal_with_high_qc(view, epoch_timestamp, action, None)
    }

    /// Build and sign a Phase-1 [`BftProposal`] carrying an optional `high_qc` (`PrepareQc`, whose
    /// `action_digest` is cryptographically authenticated inside `PrepareVote::digest()`, C1)
    /// extracted from `>= M` `ViewChangeMsg`s during view change.
    pub fn build_proposal_with_high_qc(
        &self,
        view: u64,
        epoch_timestamp: u64,
        action: BftAction,
        high_qc: Option<PrepareQc>,
    ) -> FedResult<BftProposal> {
        let local_id = self
            .quorum
            .local_guardian_id()
            .ok_or_else(|| FedError::Quorum("no local ML-DSA-65 BFT keypair configured".into()))?;
        let replica = self.bft_replica_state()?;
        let state = self.load_state()?;
        let next_seq = replica.current_epoch_seq + 1;
        let expected = self.expected_leader(next_seq, view);
        if local_id != expected {
            return Err(FedError::Quorum(format!(
                "local guardian {local_id} is not expected leader {expected} for (epoch_seq={next_seq}, view={view})"
            )));
        }
        if epoch_timestamp < state.epoch_timestamp {
            return Err(FedError::InvalidRequest(format!(
                "proposal epoch_timestamp {epoch_timestamp} < current {}",
                state.epoch_timestamp
            )));
        }

        let mut proposal = BftProposal {
            federation_id: self.federation_id,
            epoch_seq: next_seq,
            view,
            prev_epoch_hash: replica.last_epoch_hash,
            proposer_id: local_id,
            epoch_timestamp,
            action,
            high_qc,
            proposer_sig: Vec::new(),
        };
        let digest = proposal.envelope_digest();
        let sig = self.quorum.sign_local_digest(&digest)?;
        proposal.proposer_sig = sig.signature;
        Ok(proposal)
    }

    /// Construct a signed [`ViewChangeMsg`] requesting transition to `new_view` (preserving any
    /// durable `PrepareLock` including `locked_action_digest` and `locked_proposal` from
    /// `BFT_LOCK_TABLE`).
    pub fn build_view_change(&self, new_view: u64) -> FedResult<ViewChangeMsg> {
        let local_id = self
            .quorum
            .local_guardian_id()
            .ok_or_else(|| FedError::Quorum("no local ML-DSA-65 BFT keypair configured".into()))?;
        let replica = self.bft_replica_state()?;
        let mut msg = ViewChangeMsg {
            federation_id: self.federation_id,
            epoch_seq: replica.current_epoch_seq + 1,
            new_view,
            locked_view: replica.locked_view,
            locked_proposal_hash: replica.locked_proposal_hash,
            locked_action_digest: replica.locked_action_digest,
            locked_prepare_qc: replica.locked_prepare_qc,
            locked_proposal: replica.locked_proposal,
            sender_id: local_id,
            sig: Vec::new(),
        };
        let sig = self.quorum.sign_local_digest(&msg.digest())?;
        msg.sig = sig.signature;
        Ok(msg)
    }

    /// Durably record a verified `PrepareQc` lock in `BFT_LOCK_TABLE` (persisting view-independent
    /// `locked_action_digest` + `locked_proposal` so a higher-view re-proposal of the exact same
    /// action succeeds without deadlocking while conflicting actions are strictly rejected).
    #[cfg(test)]
    pub fn lock_on_prepare_qc(
        &self,
        proposal: &BftProposal,
        prepare_qc: &PrepareQc,
    ) -> FedResult<()> {
        let (action_digest, prop_hash) = proposal.digests();
        prepare_qc.verify(
            &self.quorum,
            &self.federation_id,
            proposal.epoch_seq,
            proposal.view,
            &prop_hash,
            &action_digest,
        )?;
        let _guard = self.inner.lock().unwrap();
        let mut replica = self.bft_replica_state()?;
        if proposal.epoch_seq != replica.current_epoch_seq + 1 {
            return Err(FedError::Quorum(format!(
                "cannot lock PrepareQc for epoch_seq {} (current {})",
                proposal.epoch_seq, replica.current_epoch_seq
            )));
        }
        if replica.locked_action_digest.is_none() || proposal.view >= replica.locked_view {
            replica.locked_proposal_hash = Some(prop_hash);
            replica.locked_action_digest = Some(action_digest);
            replica.locked_view = proposal.view;
            replica.locked_prepare_qc = Some(prepare_qc.clone());
            replica.locked_proposal = Some(Box::new(proposal.clone()));
            replica.current_view = replica.current_view.max(proposal.view);
            let wtx = self.storage.begin_write()?;
            FedStorage::write_bft_replica_state_in_wtx(&wtx, &replica)?;
            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    /// Phase-1 Prepare handler: independently verifies the proposal header, leader signature,
    /// anti-equivocation & `PrepareLock` safety invariants (honoring view-independent
    /// `locked_action_digest` and cryptographically bound `high_qc.action_digest`), and full
    /// [`BftAction`] semantics (including off-lock STARK verification, quorum L1 observations,
    /// and Hot Pool policy), durably persists the Prepare vote lock in `BFT_LOCK_TABLE` BEFORE
    /// returning a signed [`PrepareVote`].
    pub fn handle_prepare(&self, proposal: &BftProposal) -> FedResult<PrepareVote> {
        let local_id = self
            .quorum
            .local_guardian_id()
            .ok_or_else(|| FedError::Quorum("no local ML-DSA-65 BFT keypair configured".into()))?;
        let (action_digest, prop_hash) = self.verify_proposal_envelope(proposal)?;

        // C1: If the proposal carries a `high_qc`, verify it cryptographically AND enforce that
        // `hqc.action_digest == proposal.action_digest` (authenticated inside `PrepareVote::digest`).
        let verified_high_qc_view = if let Some(ref hqc) = proposal.high_qc {
            if hqc.epoch_seq != proposal.epoch_seq || hqc.view >= proposal.view {
                return Err(FedError::Quorum(
                    "proposal high_qc has invalid epoch_seq or view >= proposal.view".into(),
                ));
            }
            if hqc.action_digest != action_digest {
                return Err(FedError::Quorum(
                    "proposal high_qc.action_digest does not match proposal action_digest".into(),
                ));
            }
            hqc.verify(
                &self.quorum,
                &self.federation_id,
                proposal.epoch_seq,
                hqc.view,
                &hqc.proposal_hash,
                &action_digest,
            )?;
            Some(hqc.view)
        } else {
            None
        };

        // Perform heavy STARK verification & optional L1 conservation RPC checks off-lock
        // before acquiring `self.inner` (#7).
        self.verify_action_stark_off_lock(&proposal.action)?;
        let precomputed_conservation =
            if matches!(proposal.action, BftAction::ProposeMeltBatch { .. }) {
                Some(self.compute_conservation_inputs_off_lock()?)
            } else {
                None
            };

        let mut guard = self.inner.lock().unwrap();
        let state = self.load_state()?;
        let mut replica = self.bft_replica_state()?;

        if proposal.epoch_seq != replica.current_epoch_seq + 1 {
            return Err(FedError::Quorum(format!(
                "unexpected proposal epoch_seq {} (expected {})",
                proposal.epoch_seq,
                replica.current_epoch_seq + 1
            )));
        }
        if proposal.prev_epoch_hash != replica.last_epoch_hash {
            return Err(FedError::Quorum(
                "proposal prev_epoch_hash does not match replica last_epoch_hash".into(),
            ));
        }
        if proposal.view < replica.current_view {
            return Err(FedError::Quorum(format!(
                "stale proposal view {} < current_view {}",
                proposal.view, replica.current_view
            )));
        }

        // Byzantine anti-equivocation lock: NEVER sign two distinct proposals at the same (epoch_seq, view)!
        if let Some((voted_seq, voted_view, voted_hash)) = replica.voted_prepare {
            if voted_seq == proposal.epoch_seq && voted_view == proposal.view {
                if voted_hash != prop_hash {
                    return Err(FedError::Quorum(format!(
                        "equivocation rejected: already voted Prepare for a different proposal at (epoch_seq={}, view={})",
                        proposal.epoch_seq, proposal.view
                    )));
                }
                // Idempotent retry of the exact same proposal -> return identical vote.
                let mut vote = PrepareVote {
                    federation_id: self.federation_id,
                    epoch_seq: proposal.epoch_seq,
                    view: proposal.view,
                    proposal_hash: prop_hash,
                    action_digest,
                    voter_id: local_id,
                    sig: Vec::new(),
                };
                let sig = self.quorum.sign_local_digest(&vote.digest())?;
                vote.sig = sig.signature;
                return Ok(vote);
            }
        }

        // PrepareLock safety (Tendermint / HotStuff unlock rule):
        // If locked on an earlier PrepareQc at `locked_view`, accept ONLY if:
        //   (a) this higher-view proposal re-proposes the EXACT SAME `action_digest`, OR
        //   (b) this proposal carries a verified `high_qc` with strictly higher `qc.view > locked_view`
        //       (whose cryptographically authenticated `hqc.action_digest == action_digest`!).
        let locked_ad = replica
            .locked_action_digest
            .or(replica.locked_proposal_hash);
        if let Some(locked_ad) = locked_ad {
            let same_action = replica
                .locked_action_digest
                .map(|ad| ad == action_digest)
                .unwrap_or_else(|| replica.locked_proposal_hash == Some(prop_hash));
            let unlocked_by_higher_qc = verified_high_qc_view
                .map(|hv| hv > replica.locked_view)
                .unwrap_or(false);
            if !same_action && !unlocked_by_higher_qc {
                return Err(FedError::Quorum(format!(
                    "PrepareLock safety violation: locked on action {} at view {} (need matching action_digest or high_qc.view > {})",
                    hex::encode(locked_ad),
                    replica.locked_view,
                    replica.locked_view
                )));
            }
        }

        // Independently validate proposal timestamp & action semantics.
        self.validate_proposal_timestamp(&state, proposal.epoch_timestamp, &proposal.action)?;
        self.validate_bft_action(
            &mut guard,
            &state,
            proposal.epoch_seq,
            proposal.epoch_timestamp,
            &proposal.action,
            false,
            precomputed_conservation,
        )?;

        // DURABLE SAFETY LOCK: persist `voted_prepare` to `redb` BEFORE emitting signed PrepareVote!
        replica.voted_prepare = Some((proposal.epoch_seq, proposal.view, prop_hash));
        replica.current_view = replica.current_view.max(proposal.view);
        let wtx = self.storage.begin_write()?;
        FedStorage::write_bft_replica_state_in_wtx(&wtx, &replica)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        let mut vote = PrepareVote {
            federation_id: self.federation_id,
            epoch_seq: proposal.epoch_seq,
            view: proposal.view,
            proposal_hash: prop_hash,
            action_digest,
            voter_id: local_id,
            sig: Vec::new(),
        };
        let sig = self.quorum.sign_local_digest(&vote.digest())?;
        vote.sig = sig.signature;
        Ok(vote)
    }

    /// Phase-2 PreCommit handler (C1): verifies `prepare_qc` (`>= M` valid ML-DSA-65
    /// [`PrepareVote`]s bound to `(epoch_seq, view, prop_hash, action_digest)`), durably persists
    /// `locked_prepare_qc` + `locked_action_digest` in `BFT_LOCK_TABLE` via `lock_on_prepare_qc`,
    /// and returns a signed [`PreCommitVote`] under `DOMAIN_BFT_PRECOMMIT`.
    ///
    /// Guarantees that before ANY honest replica irreversibly applies state in Phase-3 Commit,
    /// `>= M` guardians are durably locked on `PrepareQc` in `redb`.
    pub fn handle_pre_commit(
        &self,
        proposal: &BftProposal,
        prepare_qc: &PrepareQc,
    ) -> FedResult<PreCommitVote> {
        let local_id = self
            .quorum
            .local_guardian_id()
            .ok_or_else(|| FedError::Quorum("no local ML-DSA-65 BFT keypair configured".into()))?;
        let (action_digest, prop_hash) = self.verify_proposal_envelope(proposal)?;
        prepare_qc.verify(
            &self.quorum,
            &self.federation_id,
            proposal.epoch_seq,
            proposal.view,
            &prop_hash,
            &action_digest,
        )?;

        // Idempotent retry if this replica already committed `proposal.epoch_seq` with the same proposal.
        if let Some(existing) = self.storage.load_bft_log_entry(proposal.epoch_seq)? {
            if existing.proposal.envelope_digest() != prop_hash {
                return Err(FedError::Quorum(format!(
                    "conflicting PreCommit at already-committed epoch_seq {}",
                    proposal.epoch_seq
                )));
            }
            let mut vote = PreCommitVote {
                federation_id: self.federation_id,
                epoch_seq: proposal.epoch_seq,
                view: proposal.view,
                proposal_hash: prop_hash,
                action_digest,
                voter_id: local_id,
                sig: Vec::new(),
            };
            vote.sig = self.quorum.sign_local_digest(&vote.digest())?.signature;
            return Ok(vote);
        }

        // Verify chain alignment and view monotonicity before durably locking in redb.
        {
            let _guard = self.inner.lock().unwrap();
            let mut replica = self.bft_replica_state()?;
            if proposal.epoch_seq != replica.current_epoch_seq + 1 {
                return Err(FedError::Quorum(format!(
                    "PreCommit epoch_seq {} != expected {}",
                    proposal.epoch_seq,
                    replica.current_epoch_seq + 1
                )));
            }
            if proposal.prev_epoch_hash != replica.last_epoch_hash {
                return Err(FedError::Quorum(
                    "PreCommit proposal prev_epoch_hash mismatch".into(),
                ));
            }
            if proposal.view < replica.current_view {
                return Err(FedError::Quorum(format!(
                    "stale PreCommit view {} < current_view {}",
                    proposal.view, replica.current_view
                )));
            }
            if replica.locked_action_digest.is_none() || proposal.view >= replica.locked_view {
                replica.locked_proposal_hash = Some(prop_hash);
                replica.locked_action_digest = Some(action_digest);
                replica.locked_view = proposal.view;
                replica.locked_prepare_qc = Some(prepare_qc.clone());
                replica.locked_proposal = Some(Box::new(proposal.clone()));
                replica.current_view = replica.current_view.max(proposal.view);
                let wtx = self.storage.begin_write()?;
                FedStorage::write_bft_replica_state_in_wtx(&wtx, &replica)?;
                wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
            }
        }

        let mut vote = PreCommitVote {
            federation_id: self.federation_id,
            epoch_seq: proposal.epoch_seq,
            view: proposal.view,
            proposal_hash: prop_hash,
            action_digest,
            voter_id: local_id,
            sig: Vec::new(),
        };
        vote.sig = self.quorum.sign_local_digest(&vote.digest())?.signature;
        Ok(vote)
    }

    /// Phase-3 Commit handler (C1): requires BOTH a verified `PrepareQc` AND a verified
    /// `$M$-of-$N$` [`PreCommitQc`] (proving `>= M` replicas durably locked in Phase 2) BEFORE
    /// irreversibly applying `proposal.action` inside a single ACID `redb` `WriteTransaction`,
    /// updating `BFT_LOCK_TABLE`, `BFT_LOG_TABLE`, and `EPOCHS_TABLE`, and returning a signed
    /// [`CommitVote`] (carrying BOTH `commit_sig` and `attestation_sig`) plus the typed
    /// [`BftActionOutcome`].
    pub fn handle_commit(
        &self,
        proposal: &BftProposal,
        prepare_qc: &PrepareQc,
        pre_commit_qc: &PreCommitQc,
    ) -> FedResult<(CommitVote, BftActionOutcome)> {
        let local_id = self
            .quorum
            .local_guardian_id()
            .ok_or_else(|| FedError::Quorum("no local ML-DSA-65 BFT keypair configured".into()))?;
        let (action_digest, prop_hash) = self.verify_proposal_envelope(proposal)?;
        prepare_qc.verify(
            &self.quorum,
            &self.federation_id,
            proposal.epoch_seq,
            proposal.view,
            &prop_hash,
            &action_digest,
        )?;
        pre_commit_qc.verify(
            &self.quorum,
            &self.federation_id,
            proposal.epoch_seq,
            proposal.view,
            &prop_hash,
            &action_digest,
        )?;

        // Check if already committed at `proposal.epoch_seq` (idempotent retry) before running STARK.
        if let Some(existing) = self.storage.load_bft_log_entry(proposal.epoch_seq)? {
            if existing.proposal.envelope_digest() != prop_hash {
                return Err(FedError::Quorum(format!(
                    "conflicting commit at already-committed epoch_seq {}",
                    proposal.epoch_seq
                )));
            }
            let att = EpochAttestation {
                federation_id: self.federation_id,
                epoch_id: existing.commit_qc.result_epoch_id,
                epoch_timestamp: existing.commit_qc.epoch_timestamp,
                tree_id: existing.commit_qc.result_tree_id,
                leaf_count: existing.commit_qc.result_leaf_count,
                anchor_root: existing.commit_qc.result_anchor_root,
            };
            let att_sig = self.quorum.sign_local_digest(&att.digest())?;
            let (mint_quote_sig, extra_mint_quote_sigs) = match &existing.proposal.action {
                BftAction::CreateMintQuote {
                    quote_id,
                    address,
                    amount_grains,
                    expiry_unix,
                    ..
                } => {
                    let mq_digest = compute_mint_quote_attestation_digest(
                        &self.federation_id,
                        quote_id,
                        address,
                        *amount_grains,
                        *expiry_unix,
                    );
                    (
                        Some(self.quorum.sign_local_digest(&mq_digest)?.signature),
                        Vec::new(),
                    )
                }
                BftAction::ConfirmDeposit {
                    quote_id,
                    credited_outpoints,
                    ..
                } => {
                    let sups =
                        self.load_confirm_deposit_supplementals(quote_id, credited_outpoints)?;
                    let mut first_sig = None;
                    let mut extra_sigs = Vec::new();
                    for (idx, sup) in sups.iter().enumerate() {
                        let mq_digest = compute_mint_quote_attestation_digest(
                            &self.federation_id,
                            &sup.quote_id,
                            &sup.address,
                            sup.requested_amount_grains,
                            sup.expiry_unix,
                        );
                        let sig = self.quorum.sign_local_digest(&mq_digest)?.signature;
                        if idx == 0 {
                            first_sig = Some(sig);
                        } else {
                            extra_sigs.push(SupplementalQuoteSig {
                                quote_id: sup.quote_id.clone(),
                                signature: sig,
                            });
                        }
                    }
                    (first_sig, extra_sigs)
                }
                _ => (None, Vec::new()),
            };
            let mut cv = CommitVote {
                federation_id: self.federation_id,
                epoch_seq: existing.epoch_seq,
                view: existing.proposal.view,
                proposal_hash: prop_hash,
                result_epoch_id: existing.commit_qc.result_epoch_id,
                result_tree_id: existing.commit_qc.result_tree_id,
                result_leaf_count: existing.commit_qc.result_leaf_count,
                result_anchor_root: existing.commit_qc.result_anchor_root,
                epoch_timestamp: existing.commit_qc.epoch_timestamp,
                voter_id: local_id,
                commit_sig: Vec::new(),
                attestation_sig: att_sig.signature,
                mint_quote_sig,
                extra_mint_quote_sigs,
            };
            cv.commit_sig = self
                .quorum
                .sign_local_digest(&cv.commit_digest())?
                .signature;
            let outcome =
                self.reconstruct_outcome_for_committed_action(&existing.proposal.action)?;
            return Ok((cv, outcome));
        }

        // Defensive off-lock STARK verification & optional L1 conservation RPC checks (#7).
        self.verify_action_stark_off_lock(&proposal.action)?;
        let precomputed_conservation =
            if matches!(proposal.action, BftAction::ProposeMeltBatch { .. }) {
                Some(self.compute_conservation_inputs_off_lock()?)
            } else {
                None
            };

        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let mut replica = self.bft_replica_state()?;

        if proposal.epoch_seq != replica.current_epoch_seq + 1 {
            return Err(FedError::Quorum(format!(
                "commit epoch_seq {} != expected {}",
                proposal.epoch_seq,
                replica.current_epoch_seq + 1
            )));
        }
        if proposal.prev_epoch_hash != replica.last_epoch_hash {
            return Err(FedError::Quorum(
                "commit proposal prev_epoch_hash mismatch".into(),
            ));
        }

        self.validate_proposal_timestamp(&state, proposal.epoch_timestamp, &proposal.action)?;
        self.validate_bft_action(
            &mut guard,
            &state,
            proposal.epoch_seq,
            proposal.epoch_timestamp,
            &proposal.action,
            false,
            precomputed_conservation,
        )?;

        let wtx = self.storage.begin_write()?;
        let (mut outcome, res_tree_id, res_leaf_count, res_anchor_root) = self
            .apply_bft_action_in_wtx(
                &wtx,
                &mut guard,
                &mut state,
                proposal.epoch_seq,
                &proposal.action,
                &[],
            )?;

        let att = EpochAttestation {
            federation_id: self.federation_id,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            tree_id: res_tree_id,
            leaf_count: res_leaf_count,
            anchor_root: res_anchor_root,
        };
        let att_sig = self.quorum.sign_local_digest(&att.digest())?;
        let mq_sig_targets: Vec<(String, GuardianSignature)> = match &proposal.action {
            BftAction::CreateMintQuote {
                quote_id,
                address,
                amount_grains,
                expiry_unix,
                ..
            } => {
                let mq_digest = compute_mint_quote_attestation_digest(
                    &self.federation_id,
                    quote_id,
                    address,
                    *amount_grains,
                    *expiry_unix,
                );
                vec![(quote_id.clone(), self.quorum.sign_local_digest(&mq_digest)?)]
            }
            BftAction::ConfirmDeposit {
                quote_id,
                credited_outpoints,
                ..
            } => {
                let sups = Self::load_confirm_deposit_supplementals_in_wtx(
                    &wtx,
                    quote_id,
                    credited_outpoints,
                )?;
                let mut targets = Vec::with_capacity(sups.len());
                for sup in sups {
                    let mq_digest = compute_mint_quote_attestation_digest(
                        &self.federation_id,
                        &sup.quote_id,
                        &sup.address,
                        sup.requested_amount_grains,
                        sup.expiry_unix,
                    );
                    targets.push((sup.quote_id, self.quorum.sign_local_digest(&mq_digest)?));
                }
                targets
            }
            _ => Vec::new(),
        };
        let mint_quote_sig = mq_sig_targets.first().map(|(_, s)| s.signature.clone());
        let extra_mint_quote_sigs: Vec<SupplementalQuoteSig> = mq_sig_targets
            .iter()
            .skip(1)
            .map(|(qid, s)| SupplementalQuoteSig {
                quote_id: qid.clone(),
                signature: s.signature.clone(),
            })
            .collect();
        let mut cv = CommitVote {
            federation_id: self.federation_id,
            epoch_seq: proposal.epoch_seq,
            view: proposal.view,
            proposal_hash: prop_hash,
            result_epoch_id: state.epoch_id,
            result_tree_id: res_tree_id,
            result_leaf_count: res_leaf_count,
            result_anchor_root: res_anchor_root,
            epoch_timestamp: state.epoch_timestamp,
            voter_id: local_id,
            commit_sig: Vec::new(),
            attestation_sig: att_sig.signature.clone(),
            mint_quote_sig,
            extra_mint_quote_sigs,
        };
        cv.commit_sig = self
            .quorum
            .sign_local_digest(&cv.commit_digest())?
            .signature;

        let initial_sigs = vec![att_sig];
        // Attach local MintQuote attestation signatures on CreateMintQuote or supplemental
        // ConfirmDeposit commits (full M-of-N quorum sigs persisted on finalize/replay, C7).
        for (target_qid, ms) in &mq_sig_targets {
            if let Some(mut q) = FedStorage::load_deposit_in_wtx(&wtx, target_qid)? {
                q.guardian_sigs = vec![ms.clone()];
                FedStorage::write_deposit_in_wtx(&wtx, &q)?;
            }
            if let BftActionOutcome::MintQuote(ref mut pub_q) = outcome {
                if pub_q.quote_id == *target_qid {
                    pub_q.guardian_sigs = vec![ms.clone()];
                }
            }
        }
        // H4: NEVER overwrite sigs on an already-issued cached response from an older epoch!
        let outcome_epoch_matches = match &outcome {
            BftActionOutcome::MintResponse(r) => r.epoch_id == state.epoch_id,
            BftActionOutcome::SwapResponse(r) => r.epoch_id == state.epoch_id,
            BftActionOutcome::MeltResponse(r) => r.epoch_id == state.epoch_id,
            BftActionOutcome::TreePruned(s) => s.pruned_at_epoch == state.epoch_id,
            _ => true,
        };
        if outcome_epoch_matches {
            outcome.set_guardian_sigs(initial_sigs.clone());
        }
        self.patch_persisted_action_sigs_in_wtx(
            &wtx,
            &proposal.action,
            state.epoch_id,
            &initial_sigs,
        )?;

        replica.current_epoch_seq = proposal.epoch_seq;
        replica.current_view = 0;
        replica.locked_proposal_hash = None;
        replica.locked_action_digest = None;
        replica.locked_view = 0;
        replica.locked_prepare_qc = None;
        replica.locked_proposal = None;
        replica.voted_prepare = None;
        replica.last_epoch_hash = compute_epoch_chain_hash(
            &self.federation_id,
            &proposal.prev_epoch_hash,
            proposal.epoch_seq,
            &prop_hash,
            &res_anchor_root,
        );

        let provisional_commit_qc = CommitQc {
            federation_id: self.federation_id,
            epoch_seq: proposal.epoch_seq,
            view: proposal.view,
            proposal_hash: prop_hash,
            result_epoch_id: state.epoch_id,
            result_tree_id: res_tree_id,
            result_leaf_count: res_leaf_count,
            result_anchor_root: res_anchor_root,
            epoch_timestamp: state.epoch_timestamp,
            votes: vec![cv.clone()],
        };
        let log_entry = BftLogEntry {
            epoch_seq: proposal.epoch_seq,
            proposal: proposal.clone(),
            prepare_qc: prepare_qc.clone(),
            pre_commit_qc: pre_commit_qc.clone(),
            commit_qc: provisional_commit_qc,
            result_epoch_id: state.epoch_id,
            result_anchor_root: res_anchor_root,
        };

        FedStorage::write_epoch(
            &wtx,
            &StoredEpochHeader {
                epoch_id: state.epoch_id,
                epoch_timestamp: state.epoch_timestamp,
                active_tree_id: state.active_tree_id,
                tree_id: res_tree_id,
                leaf_count: res_leaf_count,
                anchor_root: res_anchor_root,
                guardian_sigs: initial_sigs,
            },
        )?;
        FedStorage::write_bft_log_entry_in_wtx(&wtx, &log_entry)?;
        FedStorage::write_bft_replica_state_in_wtx(&wtx, &replica)?;
        FedStorage::write_hot_signer_in_wtx(&wtx, &guard.hot_signer)?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        guard.clock.epoch_timestamp = state.epoch_timestamp;
        Ok((cv, outcome))
    }

    /// Finalize an already-committed BFT epoch once `>= M` [`CommitVote`]s have been collected
    /// into a [`CommitQc`], persisting the full `$M$-of-$N$` ML-DSA-65 `EpochAttestation`
    /// signatures into `BFT_LOG_TABLE`, `EPOCHS_TABLE`, and cached client responses (matching
    /// `result_epoch_id` only, preserving older idempotent responses' original attestations).
    ///
    /// M1C: Cryptographic `CommitQc` signature verification runs OUTSIDE `self.inner.lock()` so a
    /// peer cannot stall the global state mutex while ML-DSA-65 signatures are checked.
    pub fn handle_finalize_commit_qc(&self, epoch_seq: u64, commit_qc: &CommitQc) -> FedResult<()> {
        let entry_pre = self
            .storage
            .load_bft_log_entry(epoch_seq)?
            .ok_or_else(|| FedError::NotFound(format!("bft log entry {epoch_seq}")))?;
        let prop_hash = entry_pre.proposal.envelope_digest();
        let att_sigs = commit_qc.verify_and_extract_attestation_sigs(
            &self.quorum,
            &self.federation_id,
            epoch_seq,
            &prop_hash,
            &entry_pre.result_anchor_root,
        )?;
        if commit_qc.result_epoch_id != entry_pre.result_epoch_id {
            return Err(FedError::Quorum(format!(
                "CommitQc result_epoch_id {} != local {}",
                commit_qc.result_epoch_id, entry_pre.result_epoch_id
            )));
        }

        let mq_sigs_to_persist: Vec<(String, Vec<GuardianSignature>)> =
            match &entry_pre.proposal.action {
                BftAction::CreateMintQuote {
                    quote_id,
                    address,
                    amount_grains,
                    expiry_unix,
                    ..
                } => vec![(
                    quote_id.clone(),
                    commit_qc.verify_and_extract_mint_quote_sigs(
                        &self.quorum,
                        &self.federation_id,
                        quote_id,
                        address,
                        *amount_grains,
                        *expiry_unix,
                    )?,
                )],
                BftAction::ConfirmDeposit {
                    quote_id,
                    credited_outpoints,
                    ..
                } if commit_qc.votes.iter().any(|v| v.mint_quote_sig.is_some()) => {
                    let sups =
                        self.load_confirm_deposit_supplementals(quote_id, credited_outpoints)?;
                    let mut extracted = Vec::with_capacity(sups.len());
                    for (idx, sup) in sups.iter().enumerate() {
                        let sigs = if idx == 0 {
                            commit_qc.verify_and_extract_mint_quote_sigs(
                                &self.quorum,
                                &self.federation_id,
                                &sup.quote_id,
                                &sup.address,
                                sup.requested_amount_grains,
                                sup.expiry_unix,
                            )?
                        } else {
                            commit_qc.verify_and_extract_extra_mint_quote_sigs(
                                &self.quorum,
                                &self.federation_id,
                                &sup.quote_id,
                                &sup.address,
                                sup.requested_amount_grains,
                                sup.expiry_unix,
                            )?
                        };
                        extracted.push((sup.quote_id.clone(), sigs));
                    }
                    extracted
                }
                _ => Vec::new(),
            };

        let _guard = self.inner.lock().unwrap();
        let mut entry = self
            .storage
            .load_bft_log_entry(epoch_seq)?
            .ok_or_else(|| FedError::NotFound(format!("bft log entry {epoch_seq}")))?;
        if entry.proposal.envelope_digest() != prop_hash
            || entry.result_anchor_root != entry_pre.result_anchor_root
            || entry.result_epoch_id != entry_pre.result_epoch_id
        {
            return Err(FedError::Quorum(
                "local bft log entry changed concurrently during finalize".into(),
            ));
        }

        let state = self.load_state()?;
        entry.commit_qc = commit_qc.clone();

        let wtx = self.storage.begin_write()?;
        FedStorage::write_bft_log_entry_in_wtx(&wtx, &entry)?;
        let active_tree_id = self
            .storage
            .load_epoch(entry.result_epoch_id)?
            .map(|h| h.active_tree_id)
            .unwrap_or(state.active_tree_id);
        FedStorage::write_epoch(
            &wtx,
            &StoredEpochHeader {
                epoch_id: commit_qc.result_epoch_id,
                epoch_timestamp: commit_qc.epoch_timestamp,
                active_tree_id,
                tree_id: commit_qc.result_tree_id,
                leaf_count: commit_qc.result_leaf_count,
                anchor_root: commit_qc.result_anchor_root,
                guardian_sigs: att_sigs.clone(),
            },
        )?;
        FedStorage::prune_superseded_epochs_in_wtx(
            &wtx,
            commit_qc.result_epoch_id,
            usize::from(self.quorum.threshold),
            EPOCHS_TABLE_KEEP_TAIL,
            EPOCHS_INLINE_PRUNE_LIMIT,
        )?;
        self.patch_persisted_action_sigs_in_wtx(
            &wtx,
            &entry.proposal.action,
            entry.result_epoch_id,
            &att_sigs,
        )?;
        for (qid, mq_sigs) in &mq_sigs_to_persist {
            if let Some(mut q) = FedStorage::load_deposit_in_wtx(&wtx, qid)? {
                q.guardian_sigs = mq_sigs.clone();
                FedStorage::write_deposit_in_wtx(&wtx, &q)?;
            }
        }
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Deterministically replay a finalized [`BftLogEntry`] pulled from a peer during catch-up
    /// synchronization after downtime or network partition.
    ///
    /// Verifies proposer signature, `$M$-of-$N$` `PrepareQc`, `$M$-of-$N$` `PreCommitQc`,
    /// `$M$-of-$N$` `CommitQc`, STARK proofs, and exact post-execution `(result_epoch_id,
    /// result_anchor_root)` convergence!
    pub fn replay_committed_entry(&self, entry: &BftLogEntry) -> FedResult<()> {
        if entry.epoch_seq != entry.proposal.epoch_seq {
            return Err(FedError::Quorum(
                "BftLogEntry epoch_seq != proposal.epoch_seq".into(),
            ));
        }
        let (action_digest, prop_hash) = self.verify_proposal_envelope(&entry.proposal)?;
        entry.prepare_qc.verify(
            &self.quorum,
            &self.federation_id,
            entry.epoch_seq,
            entry.proposal.view,
            &prop_hash,
            &action_digest,
        )?;
        entry.pre_commit_qc.verify(
            &self.quorum,
            &self.federation_id,
            entry.epoch_seq,
            entry.proposal.view,
            &prop_hash,
            &action_digest,
        )?;
        let att_sigs = entry.commit_qc.verify_and_extract_attestation_sigs(
            &self.quorum,
            &self.federation_id,
            entry.epoch_seq,
            &prop_hash,
            &entry.result_anchor_root,
        )?;
        if entry.commit_qc.result_epoch_id != entry.result_epoch_id {
            return Err(FedError::Quorum(
                "BftLogEntry commit_qc.result_epoch_id != result_epoch_id".into(),
            ));
        }

        // Idempotent check if already applied at or past `entry.epoch_seq`.
        let cur_replica = self.bft_replica_state()?;
        if entry.epoch_seq <= cur_replica.current_epoch_seq {
            let Some(existing) = self.storage.load_bft_log_entry(entry.epoch_seq)? else {
                // Already committed and pruned past the local BFT log retention window.
                return Ok(());
            };
            if existing.proposal.envelope_digest() != prop_hash
                || existing.result_anchor_root != entry.result_anchor_root
            {
                return Err(FedError::Quorum(format!(
                    "replay divergence at epoch_seq {}",
                    entry.epoch_seq
                )));
            }
            if existing.commit_qc.votes.len() < entry.commit_qc.votes.len() {
                self.handle_finalize_commit_qc(entry.epoch_seq, &entry.commit_qc)?;
            }
            return Ok(());
        }

        let replay_mq_sigs: Vec<(String, Vec<GuardianSignature>)> = match &entry.proposal.action {
            BftAction::CreateMintQuote {
                quote_id,
                address,
                amount_grains,
                expiry_unix,
                ..
            } => vec![(
                quote_id.clone(),
                entry.commit_qc.verify_and_extract_mint_quote_sigs(
                    &self.quorum,
                    &self.federation_id,
                    quote_id,
                    address,
                    *amount_grains,
                    *expiry_unix,
                )?,
            )],
            BftAction::ConfirmDeposit {
                quote_id,
                confirmed_grains,
                credited_outpoints,
                ..
            } if entry
                .commit_qc
                .votes
                .iter()
                .any(|v| v.mint_quote_sig.is_some()) =>
            {
                let parent = self
                    .storage
                    .load_deposit(quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("mint quote {quote_id}")))?;
                let (_, supplementals) = plan_confirm_deposit_chunks(
                    quote_id,
                    parent.state,
                    parent.credited_grains,
                    *confirmed_grains,
                    credited_outpoints,
                    self.config.limits.min_mint_grains,
                    self.config.limits.max_mint_grains,
                );
                let mut extracted = Vec::with_capacity(supplementals.len());
                for (idx, (sup_id, chunk_grains)) in supplementals.iter().enumerate() {
                    let sigs = if idx == 0 {
                        entry.commit_qc.verify_and_extract_mint_quote_sigs(
                            &self.quorum,
                            &self.federation_id,
                            sup_id,
                            &parent.address,
                            *chunk_grains,
                            parent.expiry_unix,
                        )?
                    } else {
                        entry.commit_qc.verify_and_extract_extra_mint_quote_sigs(
                            &self.quorum,
                            &self.federation_id,
                            sup_id,
                            &parent.address,
                            *chunk_grains,
                            parent.expiry_unix,
                        )?
                    };
                    extracted.push((sup_id.clone(), sigs));
                }
                extracted
            }
            _ => Vec::new(),
        };

        // Verify STARK proofs off-lock before acquiring state mutex.
        self.verify_action_stark_off_lock(&entry.proposal.action)?;

        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let mut replica = self.bft_replica_state()?;
        if entry.epoch_seq != replica.current_epoch_seq + 1 {
            return Err(FedError::Quorum(format!(
                "out-of-order replay: got epoch_seq {}, expected {}",
                entry.epoch_seq,
                replica.current_epoch_seq + 1
            )));
        }
        if entry.proposal.prev_epoch_hash != replica.last_epoch_hash {
            return Err(FedError::Quorum(
                "replay prev_epoch_hash chain mismatch".into(),
            ));
        }

        self.validate_proposal_timestamp(
            &state,
            entry.proposal.epoch_timestamp,
            &entry.proposal.action,
        )?;
        self.validate_bft_action(
            &mut guard,
            &state,
            entry.epoch_seq,
            entry.proposal.epoch_timestamp,
            &entry.proposal.action,
            true,
            None,
        )?;

        let wtx = self.storage.begin_write()?;
        let (_outcome, res_tree_id, res_leaf_count, res_anchor_root) = self
            .apply_bft_action_in_wtx(
                &wtx,
                &mut guard,
                &mut state,
                entry.epoch_seq,
                &entry.proposal.action,
                &att_sigs,
            )?;
        for (qid, mq_sigs) in &replay_mq_sigs {
            if let Some(mut q) = FedStorage::load_deposit_in_wtx(&wtx, qid)? {
                q.guardian_sigs = mq_sigs.clone();
                FedStorage::write_deposit_in_wtx(&wtx, &q)?;
            }
        }

        if state.epoch_id != entry.result_epoch_id
            || res_anchor_root != entry.result_anchor_root
            || res_tree_id != entry.commit_qc.result_tree_id
            || res_leaf_count != entry.commit_qc.result_leaf_count
            || state.epoch_timestamp != entry.commit_qc.epoch_timestamp
        {
            return Err(FedError::Quorum(format!(
                "deterministic replay state mismatch at epoch_seq {}: local=(epoch={}, tree={}, leaves={}, root={}) vs qc=(epoch={}, tree={}, leaves={}, root={})",
                entry.epoch_seq,
                state.epoch_id,
                res_tree_id,
                res_leaf_count,
                hex::encode(res_anchor_root),
                entry.result_epoch_id,
                entry.commit_qc.result_tree_id,
                entry.commit_qc.result_leaf_count,
                hex::encode(entry.result_anchor_root)
            )));
        }

        replica.current_epoch_seq = entry.epoch_seq;
        replica.current_view = 0;
        replica.locked_proposal_hash = None;
        replica.locked_action_digest = None;
        replica.locked_view = 0;
        replica.locked_prepare_qc = None;
        replica.locked_proposal = None;
        replica.voted_prepare = None;
        replica.last_epoch_hash = compute_epoch_chain_hash(
            &self.federation_id,
            &entry.proposal.prev_epoch_hash,
            entry.epoch_seq,
            &prop_hash,
            &res_anchor_root,
        );

        FedStorage::write_epoch(
            &wtx,
            &StoredEpochHeader {
                epoch_id: state.epoch_id,
                epoch_timestamp: state.epoch_timestamp,
                active_tree_id: state.active_tree_id,
                tree_id: res_tree_id,
                leaf_count: res_leaf_count,
                anchor_root: res_anchor_root,
                guardian_sigs: att_sigs,
            },
        )?;
        FedStorage::prune_superseded_epochs_in_wtx(
            &wtx,
            state.epoch_id,
            usize::from(self.quorum.threshold),
            EPOCHS_TABLE_KEEP_TAIL,
            EPOCHS_INLINE_PRUNE_LIMIT,
        )?;
        FedStorage::write_bft_log_entry_in_wtx(&wtx, entry)?;
        FedStorage::write_bft_replica_state_in_wtx(&wtx, &replica)?;
        FedStorage::write_hot_signer_in_wtx(&wtx, &guard.hot_signer)?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        guard.clock.epoch_timestamp = state.epoch_timestamp;
        Ok(())
    }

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
                wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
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

    fn reconstruct_outcome_for_committed_action(
        &self,
        action: &BftAction,
    ) -> FedResult<BftActionOutcome> {
        match action {
            BftAction::CreateMintQuote { quote_id, .. } => {
                if let Some(q) = self.storage.load_deposit(quote_id)? {
                    return Ok(BftActionOutcome::MintQuote(q.to_public()));
                }
            }
            BftAction::ConfirmDeposit {
                quote_id,
                credited_outpoints,
                ..
            } => {
                let sup_id = derive_supplemental_quote_id(quote_id, credited_outpoints);
                if let Some(sup) = self.storage.load_deposit(&sup_id)? {
                    return Ok(BftActionOutcome::MintQuote(sup.to_public()));
                }
                if let Some(q) = self.storage.load_deposit(quote_id)? {
                    return Ok(BftActionOutcome::MintQuote(q.to_public()));
                }
            }
            BftAction::Mint { req } => {
                if let Some(q) = self.storage.load_deposit(&req.quote_id)? {
                    if let Some(resp) = q.issued_response {
                        return Ok(BftActionOutcome::MintResponse(resp));
                    }
                }
            }
            BftAction::Swap { req } => {
                if let Some(cached) = self.storage.load_swap_idempotency(
                    &req.request_id,
                    req.in_tree_id,
                    &req.nullifiers[0],
                )? {
                    return Ok(BftActionOutcome::SwapResponse(cached.response));
                }
            }
            BftAction::CreateMeltQuote { quote_id, .. } => {
                if let Some(m) = self.storage.load_melt(quote_id)? {
                    return Ok(BftActionOutcome::MeltQuote(melt_record_to_quote(&m)));
                }
            }
            BftAction::Melt { req } => {
                if let Some(m) = self.storage.load_melt(&req.quote_id)? {
                    return Ok(BftActionOutcome::MeltResponse(melt_record_to_response(
                        &m,
                        &req.request_id,
                    )));
                }
            }
            BftAction::ProposeMeltBatch {
                batch_id, l1_txid, ..
            } => {
                return Ok(BftActionOutcome::MeltBatchProposed {
                    batch_id: batch_id.clone(),
                    l1_txid: *l1_txid,
                });
            }
            BftAction::ProposeAntiZombieSweep {
                batch_id,
                invalidation_txid,
                ..
            } => {
                return Ok(BftActionOutcome::AntiZombieSweepProposed {
                    batch_id: batch_id.clone(),
                    invalidation_txid: *invalidation_txid,
                });
            }
            BftAction::AdvanceClock {
                epoch_timestamp, ..
            } => {
                return Ok(BftActionOutcome::ClockAdvanced {
                    epoch_timestamp: *epoch_timestamp,
                });
            }
            _ => {}
        }
        Ok(BftActionOutcome::Applied)
    }

    /// Returns `true` when `u` is a Hot/Cold vault UTXO at a deposit derivation index (`>= 1`)
    /// whose address belongs to `deposit_addrs` and whose outpoint has NOT yet been credited.
    /// Prevents spending uncredited user deposit UTXOs in melt or anti-zombie sweep batches
    /// before `ConfirmDeposit` commits, using a precomputed `BTreeSet` for O(log D) lookups.
    fn is_uncredited_deposit_utxo(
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

    fn is_uncredited_deposit_outpoint(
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

    /// Returns `true` when at least one `Pending` melt with `MeltSpeed::Immediate` is queued
    /// without an assigned batch (so distributed background sync can dispatch it immediately).
    pub fn has_pending_immediate_melt(&self) -> FedResult<bool> {
        Ok(self.storage.list_all_melts()?.into_iter().any(|m| {
            m.state == MeltState::Pending && m.batch_id.is_none() && m.speed == MeltSpeed::Immediate
        }))
    }

    /// Returns `true` if any melt included in `batch_id` requested `MeltSpeed::Immediate`.
    pub fn batch_has_immediate_melt(&self, batch_id: &str) -> FedResult<bool> {
        let Some(batch) = self.storage.load_melt_batch(batch_id)? else {
            return Ok(false);
        };
        for qid in &batch.quote_ids {
            if let Some(m) = self.storage.load_melt(qid)? {
                if m.speed == MeltSpeed::Immediate {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Maximum total grains accepted in a single `ConfirmDeposit` observation before hitting the
    /// per-epoch auto-split chunk cap (`max_mint_grains * MAX_DEPOSIT_SPLIT_CHUNKS`).
    pub fn max_confirmable_deposit_grains(&self) -> u64 {
        self.config
            .limits
            .max_mint_grains
            .saturating_mul(MAX_DEPOSIT_SPLIT_CHUNKS as u64)
    }

    /// Load all supplemental quotes created by a `ConfirmDeposit` for `(quote_id, credited_outpoints)`
    /// in deterministic chunk index order (`0, 1, ...`).
    fn load_confirm_deposit_supplementals(
        &self,
        quote_id: &str,
        credited_outpoints: &[(Hash32, u32)],
    ) -> FedResult<Vec<StoredDepositQuote>> {
        let mut out = Vec::new();
        for idx in 0..MAX_DEPOSIT_SPLIT_CHUNKS {
            let sup_id = derive_supplemental_quote_id_indexed(quote_id, credited_outpoints, idx);
            match self.storage.load_deposit(&sup_id)? {
                Some(sup) => out.push(sup),
                None => break,
            }
        }
        Ok(out)
    }

    /// Write-transaction variant of [`Self::load_confirm_deposit_supplementals`].
    fn load_confirm_deposit_supplementals_in_wtx(
        wtx: &redb::WriteTransaction,
        quote_id: &str,
        credited_outpoints: &[(Hash32, u32)],
    ) -> FedResult<Vec<StoredDepositQuote>> {
        let mut out = Vec::new();
        for idx in 0..MAX_DEPOSIT_SPLIT_CHUNKS {
            let sup_id = derive_supplemental_quote_id_indexed(quote_id, credited_outpoints, idx);
            match FedStorage::load_deposit_in_wtx(wtx, &sup_id)? {
                Some(sup) => out.push(sup),
                None => break,
            }
        }
        Ok(out)
    }

    /// Fetch live UTXOs in bounded batches (`UTXOS_BATCH_CHUNK` addresses per L1 RPC) so a large
    /// 30-day monitored address set never produces an oversized single RPC payload.
    fn fetch_batched_utxos(
        &self,
        addr_hashes: &[Hash32],
    ) -> FedResult<Vec<crate::rpc_client::SpendableUtxo>> {
        if addr_hashes.is_empty() {
            return Ok(Vec::new());
        }
        let mut unique: Vec<Hash32> = Vec::with_capacity(addr_hashes.len());
        let mut seen: BTreeSet<Hash32> = BTreeSet::new();
        for &h in addr_hashes {
            if seen.insert(h) {
                unique.push(h);
            }
        }
        let mut out = Vec::new();
        for chunk in unique.chunks(UTXOS_BATCH_CHUNK) {
            out.extend(self.rpc.utxos(chunk)?);
        }
        Ok(out)
    }

    /// Fetch `address_history` in chunked batches (avoiding N+1 sequential L1 RPCs) and index
    /// returned transactions by lowercase hex `addr_hash`.
    fn fetch_batched_address_history(
        &self,
        addr_hashes: &[Hash32],
        include_mempool: bool,
    ) -> FedResult<BTreeMap<String, Vec<crate::rpc_client::AddressHistoryEntry>>> {
        let mut by_addr: BTreeMap<String, Vec<crate::rpc_client::AddressHistoryEntry>> =
            BTreeMap::new();
        if addr_hashes.is_empty() {
            return Ok(by_addr);
        }
        for chunk in addr_hashes.chunks(ADDRESS_HISTORY_BATCH_CHUNK) {
            let chunk_hex: BTreeSet<String> = chunk.iter().map(hex::encode).collect();
            let mut offset = 0usize;
            loop {
                let page = self.rpc.address_history(
                    chunk,
                    include_mempool,
                    ADDRESS_HISTORY_PAGE_LIMIT,
                    offset,
                )?;
                let count = page.len();
                for entry in page {
                    let mut target_addrs: BTreeSet<&str> = BTreeSet::new();
                    for o in &entry.wallet_outputs {
                        if chunk_hex.contains(o.addr_hash.as_str()) {
                            target_addrs.insert(o.addr_hash.as_str());
                        }
                    }
                    for addr in target_addrs {
                        by_addr
                            .entry(addr.to_string())
                            .or_default()
                            .push(entry.clone());
                    }
                }
                if count < ADDRESS_HISTORY_PAGE_LIMIT {
                    break;
                }
                offset = offset.saturating_add(count);
            }
        }
        Ok(by_addr)
    }

    /// Independently poll THIS guardian's local Scruple L1 full node for all confirmed deposits
    /// matching pending, 30-day monitored, or already-`Paid`/`Issued` (overpayment/top-up) mint
    /// quotes, returning ML-DSA-65 signed [`DepositObservation`]s (`>= M` distinct guardians'
    /// observations are required to commit `BftAction::ConfirmDeposit`) AND updating
    /// non-authoritative local confirmation progress (`SeenMempool`, `confirmations`, `l1_txid`).
    pub fn collect_local_deposit_observations(&self) -> FedResult<Vec<DepositObservation>> {
        self.collect_local_deposit_observations_bounded(usize::MAX, true)
    }

    /// Bounded variant of [`Self::collect_local_deposit_observations`] used by peer BFT handlers:
    /// - Uses a single `rpc.utxos()` pre-filter + chunked batched `address_history()` RPCs so
    ///   hundreds of expired or stuck quotes never cause N+1 RPC stalls;
    /// - Caps returned signed observations at `max_obs` (in deterministic `quote_id` order) to
    ///   bound ML-DSA-65 CPU time and HTTP response body size;
    /// - Skips `redb` write-commits when `update_progress == false` so peer GET RPCs never block
    ///   on disk fsync.
    pub fn collect_local_deposit_observations_bounded(
        &self,
        max_obs: usize,
        update_progress: bool,
    ) -> FedResult<Vec<DepositObservation>> {
        let local_id = self
            .quorum
            .local_guardian_id()
            .ok_or_else(|| FedError::Quorum("no local ML-DSA-65 BFT keypair configured".into()))?;
        let state = self.load_state()?;
        let now = state.epoch_timestamp;
        let std_confs = self.config.l1_policy.standard_confirmations;

        let mut deposits = self.storage.list_all_deposits()?;
        deposits.sort_by(|a, b| a.quote_id.cmp(&b.quote_id));

        // Collect all primary quotes still within their monitoring window.
        let monitored: Vec<StoredDepositQuote> = deposits
            .into_iter()
            .filter(|q| {
                !is_supplemental_quote_id(&q.quote_id)
                    && q.state != MintQuoteState::DoubleSpendDetected
                    && now <= q.monitor_until_unix
            })
            .collect();
        if monitored.is_empty() {
            return Ok(Vec::new());
        }

        // Chunked batched `utxos` calls across all monitored deposit addresses so expired / Paid /
        // Issued quotes with zero uncredited live UTXOs are skipped without oversized RPCs.
        let all_monitored_addrs: Vec<Hash32> = monitored.iter().map(|q| q.addr_hash).collect();
        let live_utxos = self.fetch_batched_utxos(&all_monitored_addrs)?;
        let mut addrs_with_uncredited_utxo: BTreeSet<Hash32> = BTreeSet::new();
        for su in &live_utxos {
            if self
                .storage
                .is_deposit_outpoint_credited(&su.utxo.txid, su.outpoint.out_index)?
                .is_none()
            {
                addrs_with_uncredited_utxo.insert(su.utxo.output.addr_hash);
            }
        }

        let candidates: Vec<StoredDepositQuote> = monitored
            .into_iter()
            .filter(|q| match q.state {
                MintQuoteState::Unpaid | MintQuoteState::SeenMempool => {
                    (update_progress && now <= q.expiry_unix)
                        || addrs_with_uncredited_utxo.contains(&q.addr_hash)
                }
                MintQuoteState::Expired | MintQuoteState::Paid | MintQuoteState::Issued => {
                    addrs_with_uncredited_utxo.contains(&q.addr_hash)
                }
                MintQuoteState::DoubleSpendDetected => false,
            })
            .collect();
        if candidates.is_empty() {
            return Ok(Vec::new());
        }

        let dsproofs = self.rpc.dsproofs()?;
        let ds_txids: BTreeSet<String> = dsproofs.iter().map(|d| d.original_txid.clone()).collect();
        let fed_txids = self.federation_originated_txids(true)?;

        let mut out = Vec::new();
        let mut progress_updates: Vec<(String, Hash32, u64)> = Vec::new();

        // Process candidate quotes in deterministic chunks of `ADDRESS_HISTORY_BATCH_CHUNK` so if
        // `max_obs` is reached early (e.g. 32 observations during a large backlog), we don't even
        // query L1 `address_history` for later chunks!
        let max_obs_effective = max_obs.max(1);
        for chunk in candidates.chunks(ADDRESS_HISTORY_BATCH_CHUNK) {
            if !update_progress && out.len() >= max_obs_effective {
                break;
            }
            let chunk_addrs: Vec<Hash32> = chunk.iter().map(|q| q.addr_hash).collect();
            let history_by_addr = self.fetch_batched_address_history(&chunk_addrs, true)?;

            for q in chunk {
                let addr_hex = hex::encode(q.addr_hash);
                let history = history_by_addr
                    .get(&addr_hex)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                // H3: Enforce standard_confirmations for expired quotes, Paid/Issued top-ups, or
                // when fast confs are paused.
                let base_needed = if matches!(
                    q.state,
                    MintQuoteState::Expired | MintQuoteState::Paid | MintQuoteState::Issued
                ) || now > q.expiry_unix
                    || state.fast_confirmations_paused
                {
                    std_confs
                } else {
                    q.required_confirmations
                };

                let mut candidate_entries: Vec<(Hash32, u64, u64, Vec<u32>)> = Vec::new();
                let mut fast_candidate_sum: u64 = 0;

                for entry in history {
                    if ds_txids.contains(&entry.txid) {
                        continue;
                    }
                    let Ok(raw_txid) = hex::decode(&entry.txid) else {
                        continue;
                    };
                    let Ok(txid) = Hash32::try_from(raw_txid) else {
                        continue;
                    };
                    // C2: Never credit federation-originated melt/sweep/transfer txs as user deposits.
                    if fed_txids.contains(&txid) {
                        continue;
                    }
                    let mut received: u64 = 0;
                    let mut out_indices: Vec<u32> = Vec::new();
                    for o in &entry.wallet_outputs {
                        if o.addr_hash != addr_hex {
                            continue;
                        }
                        if self
                            .storage
                            .is_deposit_outpoint_credited(&txid, o.out_index)?
                            .is_some()
                        {
                            continue;
                        }
                        received = received.saturating_add(o.amount);
                        out_indices.push(o.out_index);
                    }
                    if received == 0 {
                        continue;
                    }
                    if entry.confirmations >= base_needed {
                        fast_candidate_sum = fast_candidate_sum.saturating_add(received);
                    }
                    candidate_entries.push((txid, received, entry.confirmations, out_indices));
                }

                // H3: Enforce standard_confirmations if deposited amount exceeds fast_mint_max_grains.
                let needed = if fast_candidate_sum > self.config.l1_policy.fast_mint_max_grains {
                    std_confs
                } else {
                    base_needed
                };

                let mut ready_amount = 0u64;
                let mut ready_min_confs: Option<u64> = None;
                let mut ready_primary_txid: Option<(Hash32, u64)> = None;
                let mut ready_outpoints: Vec<(Hash32, u32)> = Vec::new();
                let mut best_pending_confirmed: Option<(Hash32, u64)> = None;
                let mut best_mempool: Option<Hash32> = None;

                for (txid, received, confs, out_indices) in candidate_entries {
                    if confs >= needed {
                        ready_amount = ready_amount.saturating_add(received);
                        ready_min_confs =
                            Some(ready_min_confs.map(|c| c.min(confs)).unwrap_or(confs));
                        // Deterministic tie-breaker (confs desc, txid asc) so all guardians agree
                        // even when multiple deposits confirm in the same L1 block.
                        let replace = ready_primary_txid
                            .map(|(cur_txid, c)| confs > c || (confs == c && txid < cur_txid))
                            .unwrap_or(true);
                        if replace {
                            ready_primary_txid = Some((txid, confs));
                        }
                        for oi in out_indices {
                            ready_outpoints.push((txid, oi));
                        }
                    } else if confs > 0 {
                        let replace = best_pending_confirmed
                            .map(|(cur_txid, c)| confs > c || (confs == c && txid < cur_txid))
                            .unwrap_or(true);
                        if replace {
                            best_pending_confirmed = Some((txid, confs));
                        }
                    } else {
                        best_mempool = Some(txid);
                    }
                }
                ready_outpoints.sort();
                ready_outpoints.dedup();

                if let Some((l1_txid, _)) = ready_primary_txid {
                    let confs = ready_min_confs.unwrap_or(needed);
                    if update_progress
                        && matches!(
                            q.state,
                            MintQuoteState::Unpaid
                                | MintQuoteState::SeenMempool
                                | MintQuoteState::Expired
                        )
                        && (q.state == MintQuoteState::Unpaid
                            || q.confirmations != confs
                            || q.l1_txid != Some(l1_txid))
                    {
                        progress_updates.push((q.quote_id.clone(), l1_txid, confs));
                    }
                    let max_confirmable = self.max_confirmable_deposit_grains();
                    if ready_amount > max_confirmable && !ready_outpoints.is_empty() {
                        if update_progress {
                            eprintln!(
                                "[scruple-mint] warning: observed deposit on quote {} ({ready_amount} grains) exceeds auto-split cap ({max_confirmable} grains = {} x max_mint_grains); skipping observation",
                                q.quote_id,
                                MAX_DEPOSIT_SPLIT_CHUNKS
                            );
                        }
                    } else if out.len() < max_obs_effective
                        && ready_amount >= self.config.limits.min_mint_grains
                        && ready_amount <= max_confirmable
                        && !ready_outpoints.is_empty()
                    {
                        let mut obs = DepositObservation {
                            federation_id: self.federation_id,
                            quote_id: q.quote_id.clone(),
                            l1_txid,
                            confirmed_grains: ready_amount,
                            confirmations: confs,
                            credited_outpoints: ready_outpoints,
                            guardian_id: local_id,
                            sig: Vec::new(),
                        };
                        obs.sig = self.quorum.sign_local_digest(&obs.digest())?.signature;
                        out.push(obs);
                    }
                } else if update_progress
                    && matches!(
                        q.state,
                        MintQuoteState::Unpaid
                            | MintQuoteState::SeenMempool
                            | MintQuoteState::Expired
                    )
                {
                    if let Some((l1_txid, confs)) = best_pending_confirmed {
                        if q.state == MintQuoteState::Unpaid
                            || q.confirmations != confs
                            || q.l1_txid != Some(l1_txid)
                        {
                            progress_updates.push((q.quote_id.clone(), l1_txid, confs));
                        }
                    } else if let Some(l1_txid) = best_mempool {
                        if q.state == MintQuoteState::Unpaid
                            || q.confirmations != 0
                            || q.l1_txid != Some(l1_txid)
                        {
                            progress_updates.push((q.quote_id.clone(), l1_txid, 0));
                        }
                    }
                }
            }
        }

        // Persist non-authoritative local progress under `self.inner` lock, re-checking current
        // quote state inside `wtx` so a concurrent BFT `ConfirmDeposit` (`Paid`) or `Mint`
        // (`Issued`) is NEVER overwritten!
        if update_progress && !progress_updates.is_empty() {
            let _guard = self.inner.lock().unwrap();
            let wtx = self.storage.begin_write()?;
            for (quote_id, l1_txid, confs) in progress_updates {
                if let Some(mut cur) = FedStorage::load_deposit_in_wtx(&wtx, &quote_id)? {
                    if matches!(
                        cur.state,
                        MintQuoteState::Unpaid
                            | MintQuoteState::SeenMempool
                            | MintQuoteState::Expired
                    ) {
                        cur.l1_txid = Some(l1_txid);
                        cur.confirmations = confs;
                        if cur.state == MintQuoteState::Unpaid {
                            cur.state = MintQuoteState::SeenMempool;
                        }
                        FedStorage::write_deposit_in_wtx(&wtx, &cur)?;
                    }
                }
            }
            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        }

        Ok(out)
    }

    /// Returns `true` if there is at least one `Issued` deposit quote that used fast
    /// confirmations and has not yet had a fast-conf reorg absorbed (used to skip peer polling
    /// when no fast-confirmed quotes exist).
    pub fn has_unabsorbed_fast_issued_quotes(&self) -> FedResult<bool> {
        Ok(self.storage.list_all_deposits()?.into_iter().any(|q| {
            q.state == MintQuoteState::Issued && q.used_fast_confirmations && !q.fast_reorg_absorbed
        }))
    }

    /// Independently poll THIS guardian's local Scruple L1 full node for any `Issued`
    /// fast-confirmed deposit quote whose credited L1 transaction has been reorged/orphaned
    /// (`get_tx` returns error, `None`, `status != "confirmed"`, `double_spend_detected`, or
    /// appears in `dsproofs`), returning ML-DSA-65 signed [`FastConfReorgObservation`]s (H3, #1).
    pub fn collect_local_fast_reorg_observations(
        &self,
    ) -> FedResult<Vec<FastConfReorgObservation>> {
        let local_id = self
            .quorum
            .local_guardian_id()
            .ok_or_else(|| FedError::Quorum("no local ML-DSA-65 BFT keypair configured".into()))?;
        let ds_txids: BTreeSet<String> = self
            .rpc
            .dsproofs()
            .unwrap_or_default()
            .into_iter()
            .map(|d| d.original_txid)
            .collect();
        let deposits = self.storage.list_all_deposits()?;
        let mut out = Vec::new();
        for q in deposits {
            if q.state != MintQuoteState::Issued
                || !q.used_fast_confirmations
                || q.fast_reorg_absorbed
            {
                continue;
            }
            let mut txids_to_check = q.credited_l1_txids.clone();
            if let Some(primary) = q.l1_txid {
                if !txids_to_check.contains(&primary) {
                    txids_to_check.push(primary);
                }
            }
            for txid in txids_to_check {
                let is_missing_or_orphaned = match self.rpc.get_tx(&txid) {
                    Err(_) | Ok(None) => true,
                    Ok(Some(ti)) => {
                        ti.status != "confirmed"
                            || ti.double_spend_detected
                            || ds_txids.contains(&ti.txid)
                    }
                };
                if is_missing_or_orphaned {
                    let mut obs = FastConfReorgObservation {
                        federation_id: self.federation_id,
                        guardian_id: local_id,
                        quote_id: q.quote_id.clone(),
                        missing_l1_txid: txid,
                        amount_grains: q.credited_grains,
                        sig: Vec::new(),
                    };
                    obs.sig = self.quorum.sign_local_digest(&obs.digest())?.signature;
                    out.push(obs);
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Independently poll THIS guardian's local Scruple L1 full node for confirmation status of
    /// `txids`, returning ML-DSA-65 signed [`TxConfirmObservation`]s (`>= M` distinct guardians'
    /// observations are required to commit `ConfirmMeltBatch` or `RefundMeltBatch`).
    pub fn collect_local_tx_observations(
        &self,
        txids: &[Hash32],
    ) -> FedResult<Vec<TxConfirmObservation>> {
        let local_id = self
            .quorum
            .local_guardian_id()
            .ok_or_else(|| FedError::Quorum("no local ML-DSA-65 BFT keypair configured".into()))?;
        let mut out = Vec::with_capacity(txids.len());
        for &txid in txids {
            let (confirmed, confirmations, block_height) = match self.rpc.get_tx(&txid)? {
                Some(info) => (
                    info.status == "confirmed",
                    info.confirmations,
                    info.block_height,
                ),
                None => (false, 0, None),
            };
            let mut obs = TxConfirmObservation {
                federation_id: self.federation_id,
                l1_txid: txid,
                confirmed,
                confirmations,
                block_height,
                guardian_id: local_id,
                sig: Vec::new(),
            };
            obs.sig = self.quorum.sign_local_digest(&obs.digest())?.signature;
            out.push(obs);
        }
        Ok(out)
    }

    /// Independently verify a BFT-committed melt batch against THIS guardian's local `MELTS_TABLE`,
    /// `PENDING_NULLIFIERS_TABLE`, `IsolatedHotSigner` rate limits, bounded fee / mandatory Hot
    /// Pool change rules (H1), and fresh L1 global conservation invariant (H6), then produce a
    /// partial Hot Pool SQIsign signature using ONLY this guardian's single local Hot key
    /// (wrapped with an outer ML-DSA-65 authentication signature).
    pub fn sign_local_melt_batch(&self, batch_id: &str) -> FedResult<MeltPartialSig> {
        let local_id = self
            .quorum
            .local_guardian_id()
            .ok_or_else(|| FedError::Quorum("no local ML-DSA-65 BFT keypair configured".into()))?;

        // H6 + #7: Freshly sync local L1 UTXOs AND compute global conservation inputs OFF
        // `self.inner.lock()` so transient 1-block lag cannot false-trip the circuit breaker and
        // synchronous L1 RPC never blocks concurrent BFT/API lock holders.
        let _ = self.sync_vault_utxos_from_l1();
        let conservation = self.compute_conservation_inputs_off_lock()?;

        let mut guard = self.inner.lock().unwrap();
        let state = self.load_state()?;
        let batch = self
            .storage
            .load_melt_batch(batch_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
        if !matches!(
            batch.state,
            MeltBatchState::Broadcasting | MeltBatchState::Broadcast
        ) {
            return Err(FedError::Conflict(format!(
                "melt batch {batch_id} is in state {:?}, cannot partial-sign",
                batch.state
            )));
        }

        let unsigned_tx = batch.decode_tx()?;
        if unsigned_tx.txid() != batch.l1_txid {
            return Err(FedError::PolicyViolation(
                "melt batch raw_tx_bytes txid mismatch".into(),
            ));
        }
        // C4: Enforce canonical Scruple L1 input & output ordering before partial-signing.
        if !unsigned_tx.inputs.windows(2).all(|w| w[0] < w[1]) {
            return Err(FedError::PolicyViolation(
                "melt batch inputs are not sorted strictly ascending by OutPoint".into(),
            ));
        }
        if !unsigned_tx.outputs.windows(2).all(|w| w[0] <= w[1]) {
            return Err(FedError::PolicyViolation(
                "melt batch outputs are not canonically sorted".into(),
            ));
        }

        // Verify every payout output strictly against BFT-committed STARK-verified melts with
        // locked nullifiers in PENDING_NULLIFIERS_TABLE.
        let mut approved = Vec::with_capacity(batch.quote_ids.len());
        let mut expected_payouts: BTreeMap<(u8, Hash32, u64), usize> = BTreeMap::new();
        let mut total_payout = 0u64;
        let mut total_fee_reserve = 0u64;
        for qid in &batch.quote_ids {
            let m = self
                .storage
                .load_melt(qid)?
                .ok_or_else(|| FedError::PolicyViolation(format!("unknown melt quote {qid}")))?;
            if m.batch_id.as_deref() != Some(batch_id) {
                return Err(FedError::PolicyViolation(format!(
                    "melt {qid} is not assigned to batch {batch_id}"
                )));
            }
            let in_tree = m.in_tree_id.ok_or_else(|| {
                FedError::PolicyViolation(format!("melt {qid} missing in_tree_id"))
            })?;
            let locked = self.storage.all_nullifiers_pending_for_quote(
                in_tree,
                &m.nullifiers,
                &m.quote_id,
            )?;
            total_payout = total_payout
                .checked_add(m.payout_amount_grains)
                .ok_or_else(|| FedError::PolicyViolation("batch payout overflow".into()))?;
            total_fee_reserve = total_fee_reserve
                .checked_add(m.fee_reserve_grains)
                .ok_or_else(|| FedError::PolicyViolation("batch fee reserve overflow".into()))?;
            approved.push(ApprovedMeltPayout {
                quote_id: m.quote_id.clone(),
                recipient_addr_version: m.recipient_addr_version,
                recipient_addr_hash: m.recipient_addr_hash,
                payout_amount_grains: m.payout_amount_grains,
                fee_reserve_grains: m.fee_reserve_grains,
                bind_digest: m.bind_digest,
                nullifiers_locked: locked,
            });
            *expected_payouts
                .entry((
                    m.recipient_addr_version,
                    m.recipient_addr_hash,
                    m.payout_amount_grains,
                ))
                .or_insert(0) += 1;
        }

        let change_hash = batch.change_descriptor.addr_hash()?;
        let mut saw_change = false;
        let mut total_out = 0u64;
        for out in &unsigned_tx.outputs {
            total_out = total_out
                .checked_add(out.amount)
                .ok_or_else(|| FedError::PolicyViolation("batch output overflow".into()))?;
            let key = (out.addr_version, out.addr_hash, out.amount);
            if let Some(cnt) = expected_payouts.get_mut(&key) {
                if *cnt > 0 {
                    *cnt -= 1;
                    continue;
                }
            }
            // C2: Change MUST go strictly to reserved Hot Payout Pool index 0 and NEVER to any
            // user deposit quote address in FED_DEPOSITS_TABLE!
            if !saw_change
                && batch.change_amount_grains >= DUST_FLOOR
                && out.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
                && out.addr_hash == change_hash
                && out.amount == batch.change_amount_grains
                && guard
                    .vault_keys
                    .lookup_by_hash(&out.addr_hash)
                    .is_some_and(|d| d.tier == VaultTier::HotPayoutPool && d.index == 0)
                && !self.storage.has_deposit_with_addr_hash(&out.addr_hash)?
            {
                saw_change = true;
                continue;
            }
            let err = guard.hot_signer.trip(format!(
                "unauthorized output in melt batch {batch_id}: addr_hash={} amount={}",
                hex::encode(out.addr_hash),
                out.amount
            ));
            let wtx = self.storage.begin_write()?;
            FedStorage::write_hot_signer_in_wtx(&wtx, &guard.hot_signer)?;
            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
            return Err(err);
        }
        if expected_payouts.values().any(|&c| c != 0) {
            return Err(FedError::PolicyViolation(format!(
                "melt batch {batch_id} missing approved payout outputs"
            )));
        }

        // H1 + C3D: Verify distinct inputs, Hot Payout Pool ownership, and that every input
        // OutPoint genuinely exists in VAULT_UTXOS_TABLE (or live L1 RPC), matches exact amount
        // and addr_hash, is mature, and is not reserved by a DIFFERENT active batch.
        let local_utxos: BTreeMap<OutPoint, VaultUtxoRecord> = self
            .storage
            .list_vault_utxos()?
            .into_iter()
            .map(|u| (u.outpoint, u))
            .collect();
        let active_reservations = self.active_utxo_reservations()?;
        let mut seen_outpoints = BTreeSet::new();
        let mut spent_utxos = Vec::with_capacity(batch.spent_inputs.len());
        let mut key_indices = Vec::with_capacity(batch.spent_inputs.len());
        let mut total_in = 0u64;
        for inp in &batch.spent_inputs {
            if !seen_outpoints.insert(inp.outpoint) {
                return Err(FedError::PolicyViolation(format!(
                    "melt batch {batch_id} contains duplicate input outpoint"
                )));
            }
            let derived = guard
                .vault_keys
                .lookup_by_hash(&inp.utxo.output.addr_hash)
                .ok_or_else(|| {
                    FedError::PolicyViolation("melt batch input address unknown to vault".into())
                })?;
            if derived.tier != VaultTier::HotPayoutPool {
                let err = guard.hot_signer.trip(format!(
                    "melt batch {batch_id} attempts to spend non-Hot-Pool input"
                ));
                let wtx = self.storage.begin_write()?;
                FedStorage::write_hot_signer_in_wtx(&wtx, &guard.hot_signer)?;
                wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                return Err(err);
            }
            if let Some(owner) = active_reservations.get(&inp.outpoint) {
                if owner != batch_id {
                    return Err(FedError::PolicyViolation(format!(
                        "melt batch {batch_id} input already reserved by active batch {owner}"
                    )));
                }
            }
            if let Some(rec) = local_utxos.get(&inp.outpoint) {
                if rec.tier != VaultTier::HotPayoutPool
                    || !rec.mature
                    || rec.utxo.output.amount != inp.utxo.output.amount
                    || rec.utxo.output.addr_hash != inp.utxo.output.addr_hash
                    || rec.utxo.output.addr_version != inp.utxo.output.addr_version
                    || rec
                        .reserved_by_batch
                        .as_deref()
                        .is_some_and(|owner| owner != batch_id)
                {
                    return Err(FedError::PolicyViolation(format!(
                        "melt batch {batch_id} input UTXO mismatch, immature, or reserved by another batch"
                    )));
                }
            } else {
                let live_ok = self
                    .rpc
                    .utxos(std::slice::from_ref(&derived.addr_hash))?
                    .into_iter()
                    .any(|u| {
                        u.outpoint == inp.outpoint
                            && u.mature
                            && u.utxo.output.amount == inp.utxo.output.amount
                            && u.utxo.output.addr_hash == inp.utxo.output.addr_hash
                            && u.utxo.output.addr_version == inp.utxo.output.addr_version
                    });
                if !live_ok {
                    return Err(FedError::PolicyViolation(format!(
                        "melt batch {batch_id} input OutPoint not found as mature UTXO on local L1"
                    )));
                }
            }
            total_in = total_in
                .checked_add(inp.utxo.output.amount)
                .ok_or_else(|| FedError::PolicyViolation("batch input sum overflow".into()))?;
            spent_utxos.push(inp.utxo.clone());
            key_indices.push(derived.index);
        }

        // H1: Enforce bounded L1 miner fee and mandatory Hot Pool change return!
        self.validate_melt_batch_fee_and_change(
            batch.spent_inputs.len(),
            batch.quote_ids.len(),
            total_in,
            total_out,
            total_payout,
            total_fee_reserve,
            batch.fee_grains,
            batch.change_amount_grains,
            saw_change,
        )?;

        // Enforce IsolatedHotSigner conservation invariant & rate limits (computed off-lock above).
        if let Err(e) = guard.hot_signer.check_melt_batch_policy(
            state.epoch_timestamp,
            conservation,
            &approved,
            false,
        ) {
            if !guard.hot_signer.is_tripped() {
                let _ = guard.hot_signer.trip(e.to_string());
                let wtx = self.storage.begin_write()?;
                FedStorage::write_hot_signer_in_wtx(&wtx, &guard.hot_signer)?;
                wtx.commit()
                    .map_err(|err| FedError::Storage(err.to_string()))?;
            }
            return Err(e);
        }

        // Produce partial SQIsign signatures using ONLY this guardian's 1 local Hot key.
        let sigs =
            guard
                .vault_keys
                .sign_partial_hot_tx(&unsigned_tx, &spent_utxos, &key_indices)?;
        let mut partial = MeltPartialSig {
            federation_id: self.federation_id,
            batch_id: batch_id.to_string(),
            l1_txid: batch.l1_txid,
            guardian_id: local_id,
            sigs,
            mldsa_sig: Vec::new(),
        };
        partial.mldsa_sig = self.quorum.sign_local_digest(&partial.digest())?.signature;
        Ok(partial)
    }

    /// Independently verify a BFT-committed anti-zombie sweep (`batch.state == Invalidating`)
    /// and produce ONLY this guardian's 1 local Hot SQIsign partial signature over the
    /// self-spend transaction (`invalidation_raw_tx_bytes`).
    pub fn sign_local_anti_zombie_sweep(&self, batch_id: &str) -> FedResult<MeltPartialSig> {
        let local_id = self
            .quorum
            .local_guardian_id()
            .ok_or_else(|| FedError::Quorum("no local ML-DSA-65 BFT keypair configured".into()))?;
        // #7: Check local L1 RPC for original melt confirmation OFF `self.inner.lock()`.
        let pre_batch = self
            .storage
            .load_melt_batch(batch_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
        if let Some(tx_info) = self.rpc.get_tx(&pre_batch.l1_txid)? {
            if tx_info.status == "confirmed" && tx_info.confirmations > 0 {
                return Err(FedError::PolicyViolation(format!(
                    "refusing to sign anti-zombie sweep: original melt tx {} already confirmed on local L1",
                    hex::encode(pre_batch.l1_txid)
                )));
            }
        }

        let guard = self.inner.lock().unwrap();
        let state = self.load_state()?;
        if let Some(reason) = &guard.hot_signer.circuit_breaker_reason {
            return Err(FedError::CircuitBreakerTripped(reason.clone()));
        }
        let batch = self
            .storage
            .load_melt_batch(batch_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
        if batch.state != MeltBatchState::Invalidating {
            return Err(FedError::Conflict(format!(
                "melt batch {batch_id} is in state {:?}, expected Invalidating for anti-zombie sweep",
                batch.state
            )));
        }
        // C3C: Refuse to sign an anti-zombie sweep before `melt_timeout_secs` has elapsed.
        if state
            .epoch_timestamp
            .saturating_sub(batch.broadcast_epoch_ts)
            < self.config.l1_policy.melt_timeout_secs
        {
            return Err(FedError::PolicyViolation(format!(
                "anti-zombie sweep for batch {batch_id} rejected before melt_timeout_secs ({}s)",
                self.config.l1_policy.melt_timeout_secs
            )));
        }
        let inv_txid = batch.invalidation_txid.ok_or_else(|| {
            FedError::PolicyViolation(format!("batch {batch_id} missing invalidation_txid"))
        })?;
        let raw_bytes = batch.invalidation_raw_tx_bytes.as_ref().ok_or_else(|| {
            FedError::PolicyViolation(format!(
                "batch {batch_id} missing invalidation_raw_tx_bytes"
            ))
        })?;
        let unsigned_tx = Transaction::from_bytes(raw_bytes)?;
        if unsigned_tx.txid() != inv_txid {
            return Err(FedError::PolicyViolation(
                "anti-zombie sweep raw tx txid mismatch".into(),
            ));
        }
        let first_inp = batch
            .spent_inputs
            .first()
            .ok_or_else(|| FedError::Storage("melt batch missing spent_inputs".into()))?;
        // C3C: Extra inputs are permitted ONLY if `first_inp` alone cannot cover single-input fee + DUST_FLOOR.
        let single_input_est_fee = crate::vault::estimate_multisig_tx_fee(
            1,
            1,
            self.config.threshold,
            self.config.guardians.len() as u8,
            &self.config.hot_signer_policy,
        )
        .max(self.config.hot_signer_policy.min_tx_fee_grains);
        if unsigned_tx.inputs.len() > 1
            && first_inp.utxo.output.amount >= single_input_est_fee.saturating_add(DUST_FLOOR)
        {
            return Err(FedError::PolicyViolation(
                "anti-zombie sweep includes unnecessary extra inputs when first input already covers fee + DUST_FLOOR".into(),
            ));
        }
        // C4: Allow sorted multi-input anti-zombie sweeps containing batch.spent_inputs[0] at any
        // canonical position while enforcing strictly ascending L1 OutPoint order.
        if !unsigned_tx.inputs.contains(&first_inp.outpoint) {
            return Err(FedError::PolicyViolation(
                "anti-zombie sweep does not spend batch.spent_inputs[0]".into(),
            ));
        }
        if !unsigned_tx.inputs.windows(2).all(|w| w[0] < w[1]) {
            return Err(FedError::PolicyViolation(
                "anti-zombie sweep inputs are not sorted strictly ascending by OutPoint".into(),
            ));
        }
        if unsigned_tx.outputs.len() != 1 {
            return Err(FedError::PolicyViolation(
                "anti-zombie sweep must have exactly 1 Hot Pool self-spend output".into(),
            ));
        }
        // C2: Sweep destination MUST be reserved Hot Payout Pool index 0 and NEVER a deposit quote address.
        let dest = &unsigned_tx.outputs[0];
        if dest.addr_version != ADDR_VERSION_MULTISIG_SQISIGN_L1
            || dest.amount < DUST_FLOOR
            || !guard
                .vault_keys
                .lookup_by_hash(&dest.addr_hash)
                .is_some_and(|d| d.tier == VaultTier::HotPayoutPool && d.index == 0)
            || self.storage.has_deposit_with_addr_hash(&dest.addr_hash)?
        {
            return Err(FedError::PolicyViolation(
                "anti-zombie sweep output must be reserved Hot Payout Pool index 0".into(),
            ));
        }

        // Resolve spent UTXOs & derivation indices from `batch.spent_inputs[0]` + local vault UTXOs.
        let active_res_other = self.active_utxo_reservations_excluding(Some(batch_id))?;
        let local_utxos: BTreeMap<OutPoint, VaultUtxoRecord> = self
            .storage
            .list_vault_utxos()?
            .into_iter()
            .map(|u| (u.outpoint, u))
            .collect();
        let mut spent_utxos = Vec::with_capacity(unsigned_tx.inputs.len());
        let mut key_indices = Vec::with_capacity(unsigned_tx.inputs.len());
        let mut seen = BTreeSet::new();
        for op in &unsigned_tx.inputs {
            if !seen.insert(*op) {
                return Err(FedError::PolicyViolation(
                    "duplicate input in anti-zombie sweep".into(),
                ));
            }
            let utxo = if *op == first_inp.outpoint {
                first_inp.utxo.clone()
            } else if let Some(rec) = local_utxos.get(op) {
                if !rec.mature
                    || rec
                        .reserved_by_batch
                        .as_deref()
                        .is_some_and(|owner| owner != batch_id)
                    || active_res_other.contains_key(op)
                {
                    return Err(FedError::PolicyViolation(
                        "anti-zombie sweep extra input is immature or reserved by another batch"
                            .into(),
                    ));
                }
                rec.utxo.clone()
            } else {
                return Err(FedError::NotFound(format!(
                    "anti-zombie sweep extra input {} not found in local VAULT_UTXOS_TABLE",
                    op.height
                )));
            };
            let derived = guard
                .vault_keys
                .lookup_by_hash(&utxo.output.addr_hash)
                .ok_or_else(|| {
                    FedError::PolicyViolation("anti-zombie sweep input not in vault".into())
                })?;
            if derived.tier != VaultTier::HotPayoutPool {
                return Err(FedError::PolicyViolation(
                    "anti-zombie sweep input is not in Hot Payout Pool".into(),
                ));
            }
            spent_utxos.push(utxo);
            key_indices.push(derived.index);
        }

        let sigs =
            guard
                .vault_keys
                .sign_partial_hot_tx(&unsigned_tx, &spent_utxos, &key_indices)?;
        let mut partial = MeltPartialSig {
            federation_id: self.federation_id,
            batch_id: batch_id.to_string(),
            l1_txid: inv_txid,
            guardian_id: local_id,
            sigs,
            mldsa_sig: Vec::new(),
        };
        partial.mldsa_sig = self.quorum.sign_local_digest(&partial.digest())?.signature;
        Ok(partial)
    }

    /// H4: Verify BOTH the outer ML-DSA-65 authentication signature AND the inner SQIsign
    /// signature(s) of a single guardian's [`MeltPartialSig`] against the batch `sighash` and
    /// that guardian's expected Hot Pool pubkey BEFORE accepting it into `collect_partial_sigs`.
    pub fn verify_partial_sig(
        &self,
        batch_id: &str,
        partial: &MeltPartialSig,
        is_anti_zombie: bool,
    ) -> FedResult<()> {
        if partial.federation_id != self.federation_id || partial.batch_id != batch_id {
            return Err(FedError::Quorum(
                "MeltPartialSig federation_id or batch_id mismatch".into(),
            ));
        }
        partial.verify_outer(&self.quorum)?;
        let expected_guardian_pos = self
            .quorum
            .sorted_guardian_ids()
            .iter()
            .position(|&gid| gid == partial.guardian_id);

        let guard = self.inner.lock().unwrap();
        let batch = self
            .storage
            .load_melt_batch(batch_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
        let (unsigned_tx, spent_utxos) = if is_anti_zombie {
            let inv_txid = batch.invalidation_txid.ok_or_else(|| {
                FedError::PolicyViolation(format!("batch {batch_id} missing invalidation_txid"))
            })?;
            if partial.l1_txid != inv_txid {
                return Err(FedError::Quorum(
                    "anti-zombie MeltPartialSig l1_txid mismatch".into(),
                ));
            }
            let raw_bytes = batch.invalidation_raw_tx_bytes.as_ref().ok_or_else(|| {
                FedError::PolicyViolation(format!(
                    "batch {batch_id} missing invalidation_raw_tx_bytes"
                ))
            })?;
            let unsigned_tx = Transaction::from_bytes(raw_bytes)?;
            let first_inp = batch
                .spent_inputs
                .first()
                .ok_or_else(|| FedError::Storage("melt batch missing spent_inputs".into()))?;
            let local_utxos: BTreeMap<OutPoint, VaultUtxoRecord> = self
                .storage
                .list_vault_utxos()?
                .into_iter()
                .map(|u| (u.outpoint, u))
                .collect();
            let mut spent_utxos = Vec::with_capacity(unsigned_tx.inputs.len());
            for op in &unsigned_tx.inputs {
                if *op == first_inp.outpoint {
                    spent_utxos.push(first_inp.utxo.clone());
                } else if let Some(rec) = local_utxos.get(op) {
                    spent_utxos.push(rec.utxo.clone());
                } else {
                    return Err(FedError::NotFound(format!(
                        "anti-zombie sweep input {} missing from VAULT_UTXOS_TABLE",
                        op.height
                    )));
                }
            }
            (unsigned_tx, spent_utxos)
        } else {
            if partial.l1_txid != batch.l1_txid {
                return Err(FedError::Quorum("MeltPartialSig l1_txid mismatch".into()));
            }
            let unsigned_tx = batch.decode_tx()?;
            let spent_utxos: Vec<Utxo> =
                batch.spent_inputs.iter().map(|i| i.utxo.clone()).collect();
            (unsigned_tx, spent_utxos)
        };

        guard.vault_keys.verify_partial_hot_sigs(
            &unsigned_tx,
            &spent_utxos,
            &partial.sigs,
            expected_guardian_pos,
        )
    }

    /// Verify `>= M` distinct guardians' [`MeltPartialSig`]s for an `Invalidating` melt batch's
    /// anti-zombie self-spend, assemble the canonical signed `TxAuth::Multisig` sweep tx, persist
    /// `invalidation_raw_tx_bytes`, and return `(invalidation_txid, raw_tx_bytes)`.
    pub fn verify_and_assemble_anti_zombie_sweep(
        &self,
        batch_id: &str,
        partial_sigs: &[MeltPartialSig],
    ) -> FedResult<(Hash32, Vec<u8>)> {
        if partial_sigs.len() > self.quorum.guardians.len() {
            return Err(FedError::Quorum(format!(
                "anti-zombie partial_sigs length {} exceeds guardian count {}",
                partial_sigs.len(),
                self.quorum.guardians.len()
            )));
        }
        let guard = self.inner.lock().unwrap();
        let mut batch = self
            .storage
            .load_melt_batch(batch_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
        if batch.state != MeltBatchState::Invalidating {
            return Err(FedError::Conflict(format!(
                "melt batch {batch_id} is in state {:?}, expected Invalidating",
                batch.state
            )));
        }
        let inv_txid = batch.invalidation_txid.ok_or_else(|| {
            FedError::PolicyViolation(format!("batch {batch_id} missing invalidation_txid"))
        })?;
        let raw_bytes = batch.invalidation_raw_tx_bytes.as_ref().ok_or_else(|| {
            FedError::PolicyViolation(format!(
                "batch {batch_id} missing invalidation_raw_tx_bytes"
            ))
        })?;
        let unsigned_tx = Transaction::from_bytes(raw_bytes)?;
        if unsigned_tx.txid() != inv_txid {
            return Err(FedError::PolicyViolation(
                "anti-zombie sweep txid mismatch during assembly".into(),
            ));
        }

        let mut seen_guardians = BTreeSet::new();
        let mut verified_partials: Vec<crate::vault::GuardianPartialSigs> = Vec::new();
        for ps in partial_sigs {
            if ps.federation_id != self.federation_id
                || ps.batch_id != batch_id
                || ps.l1_txid != inv_txid
                || seen_guardians.contains(&ps.guardian_id)
            {
                continue;
            }
            if ps.verify_outer(&self.quorum).is_ok() {
                seen_guardians.insert(ps.guardian_id);
                verified_partials.push((ps.guardian_id, ps.sigs.clone()));
            }
        }
        if verified_partials.len() < self.quorum.threshold as usize {
            return Err(FedError::Quorum(format!(
                "verify_and_assemble_anti_zombie_sweep: only {} valid ML-DSA-authenticated partial sigs, need >= {}",
                verified_partials.len(),
                self.quorum.threshold
            )));
        }

        let first_inp = batch
            .spent_inputs
            .first()
            .ok_or_else(|| FedError::Storage("melt batch missing spent_inputs".into()))?;
        let local_utxos: BTreeMap<OutPoint, VaultUtxoRecord> = self
            .storage
            .list_vault_utxos()?
            .into_iter()
            .map(|u| (u.outpoint, u))
            .collect();
        let mut spent_utxos = Vec::with_capacity(unsigned_tx.inputs.len());
        for op in &unsigned_tx.inputs {
            if *op == first_inp.outpoint {
                spent_utxos.push(first_inp.utxo.clone());
            } else if let Some(rec) = local_utxos.get(op) {
                spent_utxos.push(rec.utxo.clone());
            } else {
                return Err(FedError::NotFound(format!(
                    "anti-zombie sweep input {} missing from VAULT_UTXOS_TABLE",
                    op.height
                )));
            }
        }

        let signed_tx = guard.vault_keys.assemble_hot_tx_with_partial_sigs(
            &unsigned_tx,
            &spent_utxos,
            &verified_partials,
        )?;
        let txid = signed_tx.txid();
        if txid != inv_txid {
            return Err(FedError::PolicyViolation(
                "assembled anti-zombie sweep txid mismatch".into(),
            ));
        }
        let raw_tx_bytes = signed_tx.to_bytes();
        batch.invalidation_raw_tx_bytes = Some(raw_tx_bytes.clone());

        let wtx = self.storage.begin_write()?;
        FedStorage::write_melt_batch_in_wtx(&wtx, &batch)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        Ok((txid, raw_tx_bytes))
    }

    /// Verify `>= M` distinct guardians' [`MeltPartialSig`]s (both outer ML-DSA-65 auth sigs and
    /// inner SQIsign Level-1 signatures), assemble the canonical `TxAuth::Multisig` Scruple L1
    /// transaction, persist its signed `raw_tx_bytes` to `VAULT_UTXOS_TABLE`, and return
    /// `(l1_txid, raw_tx_bytes)` ready for `rpc.submit_tx`.
    pub fn verify_and_assemble_melt_batch(
        &self,
        batch_id: &str,
        partial_sigs: &[MeltPartialSig],
    ) -> FedResult<(Hash32, Vec<u8>)> {
        if partial_sigs.len() > self.quorum.guardians.len() {
            return Err(FedError::Quorum(format!(
                "melt partial_sigs length {} exceeds guardian count {}",
                partial_sigs.len(),
                self.quorum.guardians.len()
            )));
        }
        let guard = self.inner.lock().unwrap();
        let mut batch = self
            .storage
            .load_melt_batch(batch_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
        let unsigned_tx = batch.decode_tx()?;
        if unsigned_tx.txid() != batch.l1_txid {
            return Err(FedError::PolicyViolation(
                "melt batch txid mismatch during assembly".into(),
            ));
        }

        let mut seen_guardians = BTreeSet::new();
        let mut verified_partials: Vec<crate::vault::GuardianPartialSigs> = Vec::new();
        for ps in partial_sigs {
            if ps.federation_id != self.federation_id
                || ps.batch_id != batch_id
                || ps.l1_txid != batch.l1_txid
                || seen_guardians.contains(&ps.guardian_id)
            {
                continue;
            }
            if ps.verify_outer(&self.quorum).is_ok() {
                seen_guardians.insert(ps.guardian_id);
                verified_partials.push((ps.guardian_id, ps.sigs.clone()));
            }
        }
        if verified_partials.len() < self.quorum.threshold as usize {
            return Err(FedError::Quorum(format!(
                "verify_and_assemble_melt_batch: only {} valid ML-DSA-authenticated partial sigs, need >= {}",
                verified_partials.len(),
                self.quorum.threshold
            )));
        }

        let spent_utxos: Vec<Utxo> = batch.spent_inputs.iter().map(|i| i.utxo.clone()).collect();
        let signed_tx = guard.vault_keys.assemble_hot_tx_with_partial_sigs(
            &unsigned_tx,
            &spent_utxos,
            &verified_partials,
        )?;
        let txid = signed_tx.txid();
        if txid != batch.l1_txid {
            return Err(FedError::PolicyViolation(
                "assembled melt batch txid mismatch".into(),
            ));
        }
        let raw_tx_bytes = signed_tx.to_bytes();
        batch.raw_tx_bytes = raw_tx_bytes.clone();

        let wtx = self.storage.begin_write()?;
        FedStorage::write_melt_batch_in_wtx(&wtx, &batch)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        Ok((txid, raw_tx_bytes))
    }

    // --- Distributed BFT internal helpers ---

    fn verify_proposal_envelope(&self, proposal: &BftProposal) -> FedResult<(Hash32, Hash32)> {
        if proposal.federation_id != self.federation_id {
            return Err(FedError::Quorum("proposal federation_id mismatch".into()));
        }
        let expected = self.expected_leader(proposal.epoch_seq, proposal.view);
        if proposal.proposer_id != expected {
            return Err(FedError::Quorum(format!(
                "proposal proposer_id {} != expected leader {expected} for (epoch_seq={}, view={})",
                proposal.proposer_id, proposal.epoch_seq, proposal.view
            )));
        }
        let (action_digest, envelope_digest) = proposal.digests();
        proposal.verify_proposer_sig_with_digest(&self.quorum, &envelope_digest)?;
        Ok((action_digest, envelope_digest))
    }

    /// H1 shared fee-bound & mandatory Hot Pool change check enforced in BOTH `validate_bft_action`
    /// and `sign_local_melt_batch` so a Byzantine leader can never burn Hot Pool UTXOs as L1 fees.
    #[allow(clippy::too_many_arguments)]
    fn validate_melt_batch_fee_and_change(
        &self,
        num_inputs: usize,
        num_melts: usize,
        total_in: u64,
        total_out: u64,
        total_payout: u64,
        total_fee_reserve: u64,
        fee_grains: u64,
        change_amount_grains: u64,
        has_change_output: bool,
    ) -> FedResult<()> {
        if total_out != total_payout.saturating_add(change_amount_grains) {
            return Err(FedError::PolicyViolation(
                "melt batch output total mismatch".into(),
            ));
        }
        if total_in != total_out.saturating_add(fee_grains) {
            return Err(FedError::PolicyViolation(
                "melt batch input/output/fee conservation mismatch".into(),
            ));
        }
        let estimated_fee = crate::vault::estimate_multisig_tx_fee(
            num_inputs,
            num_melts + 1,
            self.config.threshold,
            self.config.guardians.len() as u8,
            &self.config.hot_signer_policy,
        );
        let min_fee = self.config.hot_signer_policy.min_tx_fee_grains;
        let max_allowed_fee = estimated_fee
            .max(total_fee_reserve)
            .max(min_fee)
            .saturating_add(DUST_FLOOR);
        if fee_grains > max_allowed_fee {
            return Err(FedError::PolicyViolation(format!(
                "melt batch fee_grains {fee_grains} exceeds maximum allowed {max_allowed_fee}"
            )));
        }
        let expected_fee = estimated_fee.min(total_fee_reserve.max(min_fee));
        let expected_raw_change = total_in
            .saturating_sub(total_payout)
            .saturating_sub(expected_fee);
        if expected_raw_change >= DUST_FLOOR
            && (!has_change_output || change_amount_grains < DUST_FLOOR)
        {
            return Err(FedError::PolicyViolation(format!(
                "melt batch omitted mandatory Hot Pool change output (expected >= {expected_raw_change} grains)"
            )));
        }
        Ok(())
    }

    fn validate_proposal_timestamp(
        &self,
        state: &StoredFederationState,
        proposal_ts: u64,
        action: &BftAction,
    ) -> FedResult<()> {
        match action {
            BftAction::AdvanceClock {
                epoch_timestamp, ..
            } => {
                if proposal_ts != *epoch_timestamp {
                    return Err(FedError::InvalidRequest(format!(
                        "AdvanceClock proposal epoch_timestamp {proposal_ts} != action epoch_timestamp {epoch_timestamp}"
                    )));
                }
            }
            _ => {
                if proposal_ts != state.epoch_timestamp {
                    return Err(FedError::InvalidRequest(format!(
                        "non-AdvanceClock proposal epoch_timestamp {proposal_ts} != current consensus timestamp {}",
                        state.epoch_timestamp
                    )));
                }
            }
        }
        Ok(())
    }

    fn verify_action_stark_off_lock(&self, action: &BftAction) -> FedResult<()> {
        match action {
            BftAction::Swap { req } => {
                validate_swap_shape(req, &self.config.fees, &self.config.limits)?;
                let req_hash = hash_swap_request(req);
                if let Some(cached) = self.storage.load_swap_idempotency(
                    &req.request_id,
                    req.in_tree_id,
                    &req.nullifiers[0],
                )? {
                    if cached.request_hash == req_hash {
                        return Ok(());
                    }
                    return Err(FedError::Conflict("swap idempotency conflict".into()));
                }
                let expected_bind = compute_swap_bind_digest(&req.request_id, &req.recovery_hints);
                if req.bind_digest != expected_bind {
                    return Err(FedError::InvalidRequest(
                        "bind_digest does not match canonical swap request payload".into(),
                    ));
                }
                let proof_bytes = decode_stark_proof(
                    &req.stark_proof_b64,
                    self.config.limits.max_stark_proof_bytes,
                )?;
                let statement = SwapMeltStatement {
                    federation_id: self.federation_id,
                    in_tree_id: req.in_tree_id,
                    out_tree_id: req.out_tree_id,
                    anchor_root: req.anchor_root,
                    nullifiers: req.nullifiers.clone(),
                    out_commitments: req.out_commitments.clone(),
                    in_lock_hashes: req.in_lock_hashes.clone(),
                    melt_amount: 0,
                    fee: req.fee,
                    bind_digest: req.bind_digest,
                };
                self.verifier.verify_swap_melt(&statement, &proof_bytes)?;
                Ok(())
            }
            BftAction::Melt { req } => {
                validate_melt_shape(req, &self.config.limits)?;
                let req_hash = hash_melt_request(req);
                if let Some(cached) = self.storage.load_melt_idempotency(
                    &req.request_id,
                    req.in_tree_id,
                    &req.nullifiers[0],
                )? {
                    if cached.request_hash == req_hash {
                        return Ok(());
                    }
                    return Err(FedError::Conflict("melt idempotency conflict".into()));
                }
                let quote_snap = self
                    .storage
                    .load_melt(&req.quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt quote {}", req.quote_id)))?;
                let refund_note_id = req.refund_note_id.unwrap_or([0u8; 32]);
                let refund_lock_hash = req.refund_lock_hash.unwrap_or(BEARER_LOCK_HASH);
                let expected_bind = compute_melt_bind_digest_with_refund(
                    &req.request_id,
                    &req.quote_id,
                    quote_snap.recipient_addr_version,
                    &quote_snap.recipient_addr_hash,
                    quote_snap.payout_amount_grains,
                    &refund_note_id,
                    &refund_lock_hash,
                    &req.recovery_hints,
                    req.refund_recovery_hint.as_ref(),
                );
                if req.bind_digest != expected_bind {
                    return Err(FedError::InvalidRequest(
                        "bind_digest does not match canonical melt request payload".into(),
                    ));
                }
                let proof_bytes = decode_stark_proof(
                    &req.stark_proof_b64,
                    self.config.limits.max_stark_proof_bytes,
                )?;
                let melt_amount = quote_snap
                    .payout_amount_grains
                    .checked_add(quote_snap.fee_reserve_grains)
                    .ok_or_else(|| FedError::InvalidRequest("melt_amount overflow".into()))?;
                validate_non_negative_amount(melt_amount)?;
                let statement = SwapMeltStatement {
                    federation_id: self.federation_id,
                    in_tree_id: req.in_tree_id,
                    out_tree_id: req.out_tree_id,
                    anchor_root: req.anchor_root,
                    nullifiers: req.nullifiers.clone(),
                    out_commitments: req.out_commitments.clone(),
                    in_lock_hashes: req.in_lock_hashes.clone(),
                    melt_amount,
                    fee: req.fee,
                    bind_digest: req.bind_digest,
                };
                self.verifier.verify_swap_melt(&statement, &proof_bytes)?;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Compute global conservation inputs WITHOUT holding `self.inner.lock()` across any
    /// synchronous L1 RPC calls (`rpc.get_tx`, `rpc.utxos`) (#7).
    fn compute_conservation_inputs_off_lock(&self) -> FedResult<ConservationInputs> {
        let (state, cached, tracked) = {
            let guard = self.inner.lock().unwrap();
            let state = self.load_state()?;
            let cached = self.storage.list_vault_utxos()?;
            let tracked = guard.vault_keys.tracked_addr_hashes(None);
            (state, cached, tracked)
        };
        let confirmed_txids = self.snapshot_confirmed_batch_txids_off_lock()?;

        let compute = |utxos: &[VaultUtxoRecord]| -> FedResult<ConservationInputs> {
            let confirmed_cold_utxos_grains: u64 = utxos
                .iter()
                .filter(|u| u.tier == VaultTier::ColdReserve)
                .map(|u| u.utxo.output.amount)
                .sum();
            let confirmed_hot_utxos_grains: u64 = utxos
                .iter()
                .filter(|u| u.tier == VaultTier::HotPayoutPool)
                .map(|u| u.utxo.output.amount)
                .sum();
            let inflight_mined_melt_liabilities_grains =
                self.inflight_mined_melt_liabilities_with_confirmed(utxos, &confirmed_txids)?;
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

    #[allow(clippy::too_many_arguments)]
    fn validate_bft_action(
        &self,
        guard: &mut EngineMutable,
        state: &StoredFederationState,
        proposal_epoch_seq: u64,
        proposal_ts: u64,
        action: &BftAction,
        is_replay: bool,
        precomputed_conservation: Option<ConservationInputs>,
    ) -> FedResult<()> {
        let std_confs = self.config.l1_policy.standard_confirmations;

        match action {
            BftAction::CreateMintQuote {
                quote_id,
                deposit_index,
                amount_grains,
                created_unix,
                expiry_unix,
                monitor_until_unix,
                is_hot_address,
                address,
            } => {
                if state.status == FederationStatus::Migrating {
                    return Err(FedError::FederationMigrating);
                }
                if quote_id.trim().is_empty() {
                    return Err(FedError::InvalidRequest("empty quote_id".into()));
                }
                if self.storage.load_deposit(quote_id)?.is_some() {
                    return Err(FedError::Conflict(format!(
                        "mint quote {quote_id} already exists"
                    )));
                }
                if *amount_grains < self.config.limits.min_mint_grains
                    || *amount_grains > self.config.limits.max_mint_grains
                {
                    return Err(FedError::InvalidRequest(
                        "mint quote amount out of bounds".into(),
                    ));
                }
                if *created_unix != state.epoch_timestamp {
                    return Err(FedError::InvalidRequest(format!(
                        "mint quote created_unix {created_unix} != current consensus timestamp {}",
                        state.epoch_timestamp
                    )));
                }
                if expiry_unix < created_unix || monitor_until_unix < expiry_unix {
                    return Err(FedError::InvalidRequest(
                        "invalid mint quote expiry/monitor timestamps".into(),
                    ));
                }
                if expiry_unix.saturating_sub(*created_unix) > self.config.mint_quote_ttl_secs {
                    return Err(FedError::PolicyViolation(format!(
                        "mint quote TTL {}s exceeds mint_quote_ttl_secs {}s",
                        expiry_unix.saturating_sub(*created_unix),
                        self.config.mint_quote_ttl_secs
                    )));
                }
                if monitor_until_unix.saturating_sub(*expiry_unix)
                    > self.config.l1_policy.late_deposit_monitor_secs
                {
                    return Err(FedError::PolicyViolation(format!(
                        "mint quote monitor window {}s exceeds late_deposit_monitor_secs {}s",
                        monitor_until_unix.saturating_sub(*expiry_unix),
                        self.config.l1_policy.late_deposit_monitor_secs
                    )));
                }
                // #10: 100% deterministic static Hot Pool cap guard (never depends on async local hot_balance).
                if *is_hot_address
                    && *amount_grains > self.config.hot_signer_policy.hot_pool_cap_grains
                {
                    return Err(FedError::PolicyViolation(format!(
                        "hot deposit quote amount {} exceeds hot_pool_cap_grains {}",
                        amount_grains, self.config.hot_signer_policy.hot_pool_cap_grains
                    )));
                }
                if !is_replay && self.config.max_active_unpaid_mint_quotes > 0 {
                    let active_unpaid = self
                        .storage
                        .count_active_unpaid_deposits(state.epoch_timestamp)?;
                    if active_unpaid >= self.config.max_active_unpaid_mint_quotes {
                        return Err(FedError::PolicyViolation(format!(
                            "active unpaid mint quote cap reached ({active_unpaid}/{})",
                            self.config.max_active_unpaid_mint_quotes
                        )));
                    }
                }
                let tier = if *is_hot_address {
                    VaultTier::HotPayoutPool
                } else {
                    VaultTier::ColdReserve
                };
                // C2 + H1: Index 0 is reserved exclusively for internal change/sweep/refill;
                // deposit quotes MUST start at index 1 and strictly match `expected_next_index`
                // so a Byzantine leader cannot reuse historical deposit addresses or jump indices!
                if *deposit_index == 0 {
                    return Err(FedError::PolicyViolation(
                        "deposit_index 0 is reserved for internal vault change/sweeps".into(),
                    ));
                }
                let expected_next_index = match tier {
                    VaultTier::ColdReserve => state.next_cold_index.max(1),
                    VaultTier::HotPayoutPool => state.next_hot_index.max(1),
                };
                if *deposit_index != expected_next_index {
                    return Err(FedError::PolicyViolation(format!(
                        "mint quote deposit_index {deposit_index} != expected {expected_next_index} for {tier:?}"
                    )));
                }
                let derived = guard.vault_keys.derive_address(tier, *deposit_index)?;
                if &derived.address != address {
                    return Err(FedError::InvalidRequest(format!(
                        "mint quote address {address} does not match derived {} at ({tier:?}, {deposit_index})",
                        derived.address
                    )));
                }
                if self
                    .storage
                    .has_deposit_with_addr_hash(&derived.addr_hash)?
                {
                    return Err(FedError::Conflict(format!(
                        "mint quote address {address} already assigned to an existing deposit quote"
                    )));
                }
                Ok(())
            }
            BftAction::ConfirmDeposit {
                quote_id,
                l1_txid,
                confirmed_grains,
                confirmations,
                credited_outpoints,
                observations,
            } => {
                if is_supplemental_quote_id(quote_id) {
                    return Err(FedError::InvalidRequest(format!(
                        "ConfirmDeposit target {quote_id} must be a primary mint quote"
                    )));
                }
                let q = self
                    .storage
                    .load_deposit(quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("mint quote {quote_id}")))?;
                if q.state == MintQuoteState::DoubleSpendDetected {
                    return Err(FedError::Conflict(format!(
                        "mint quote {quote_id} is in state {:?}",
                        q.state
                    )));
                }
                let max_confirmable = self.max_confirmable_deposit_grains();
                if *confirmed_grains < self.config.limits.min_mint_grains
                    || *confirmed_grains > max_confirmable
                {
                    return Err(FedError::InvalidRequest(format!(
                        "confirmed deposit amount {confirmed_grains} grains is outside allowed auto-split bounds [{}..={max_confirmable}]",
                        self.config.limits.min_mint_grains
                    )));
                }
                if !is_replay && credited_outpoints.is_empty() {
                    return Err(FedError::InvalidRequest(
                        "ConfirmDeposit requires at least one credited outpoint".into(),
                    ));
                }
                if !credited_outpoints.windows(2).all(|w| w[0] < w[1]) {
                    return Err(FedError::InvalidRequest(
                        "ConfirmDeposit credited_outpoints must be strictly sorted and unique"
                            .into(),
                    ));
                }
                // C2: Never allow a federation-originated melt/sweep txid to confirm a user deposit.
                let fed_txids = self.federation_originated_txids(false)?;
                if fed_txids.contains(l1_txid) {
                    return Err(FedError::PolicyViolation(
                        "ConfirmDeposit cannot credit a federation-originated melt/sweep transaction"
                            .into(),
                    ));
                }
                for (txid, out_index) in credited_outpoints {
                    if fed_txids.contains(txid) {
                        return Err(FedError::PolicyViolation(
                            "ConfirmDeposit outpoint belongs to a federation-originated melt/sweep transaction"
                                .into(),
                        ));
                    }
                    if let Some(prev_qid) = self
                        .storage
                        .is_deposit_outpoint_credited(txid, *out_index)?
                    {
                        return Err(FedError::Conflict(format!(
                            "deposit outpoint {}:{} already credited to {prev_qid}",
                            hex::encode(txid),
                            out_index
                        )));
                    }
                }
                // H3: Enforce standard_confirmations when quote is expired, already Paid/Issued
                // (additional deposit/overpayment), fast confs paused, OR exceeds fast_mint_max_grains.
                let needed = if matches!(
                    q.state,
                    MintQuoteState::Expired | MintQuoteState::Paid | MintQuoteState::Issued
                ) || proposal_ts > q.expiry_unix
                    || state.fast_confirmations_paused
                    || *confirmed_grains > self.config.l1_policy.fast_mint_max_grains
                {
                    std_confs
                } else {
                    q.required_confirmations
                };
                if *confirmations < needed {
                    return Err(FedError::PolicyViolation(format!(
                        "deposit confirmations {confirmations} < required {needed}"
                    )));
                }
                if observations.len() > self.quorum.guardians.len() {
                    return Err(FedError::Quorum(format!(
                        "ConfirmDeposit observations length {} exceeds guardian count {}",
                        observations.len(),
                        self.quorum.guardians.len()
                    )));
                }
                let mut valid_guardians = BTreeSet::new();
                for obs in observations {
                    if obs.federation_id == self.federation_id
                        && obs.quote_id == *quote_id
                        && obs.l1_txid == *l1_txid
                        && obs.confirmed_grains == *confirmed_grains
                        && obs.confirmations >= needed
                        && obs.credited_outpoints == *credited_outpoints
                        && !valid_guardians.contains(&obs.guardian_id)
                        && obs.verify(&self.quorum).is_ok()
                    {
                        valid_guardians.insert(obs.guardian_id);
                    }
                }
                if valid_guardians.len() < self.quorum.threshold as usize {
                    return Err(FedError::Quorum(format!(
                        "ConfirmDeposit requires >= {} distinct valid DepositObservations, got {}",
                        self.quorum.threshold,
                        valid_guardians.len()
                    )));
                }
                Ok(())
            }
            BftAction::RecordFastConfReorg {
                quote_id,
                observations,
            } => {
                let q = self
                    .storage
                    .load_deposit(quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("mint quote {quote_id}")))?;
                if q.state != MintQuoteState::Issued {
                    return Err(FedError::Conflict(format!(
                        "RecordFastConfReorg requires Issued quote {quote_id}, got {:?}",
                        q.state
                    )));
                }
                if !q.used_fast_confirmations {
                    return Err(FedError::PolicyViolation(format!(
                        "RecordFastConfReorg rejected: quote {quote_id} did not use fast confirmations"
                    )));
                }
                if q.fast_reorg_absorbed {
                    return Err(FedError::Conflict(format!(
                        "RecordFastConfReorg already absorbed for quote {quote_id}"
                    )));
                }
                if observations.len() > self.quorum.guardians.len() {
                    return Err(FedError::Quorum(format!(
                        "RecordFastConfReorg observations length {} exceeds guardian count {}",
                        observations.len(),
                        self.quorum.guardians.len()
                    )));
                }
                let mut expected_txids = q.credited_l1_txids.clone();
                if let Some(primary) = q.l1_txid {
                    if !expected_txids.contains(&primary) {
                        expected_txids.push(primary);
                    }
                }
                let mut valid_guardians = BTreeSet::new();
                for obs in observations {
                    let txid_ok =
                        expected_txids.is_empty() || expected_txids.contains(&obs.missing_l1_txid);
                    if obs.federation_id == self.federation_id
                        && obs.quote_id == *quote_id
                        && obs.amount_grains == q.credited_grains
                        && txid_ok
                        && !valid_guardians.contains(&obs.guardian_id)
                        && obs.verify(&self.quorum).is_ok()
                    {
                        valid_guardians.insert(obs.guardian_id);
                    }
                }
                if valid_guardians.len() < self.quorum.threshold as usize {
                    return Err(FedError::Quorum(format!(
                        "RecordFastConfReorg requires >= {} distinct valid FastConfReorgObservations, got {}",
                        self.quorum.threshold,
                        valid_guardians.len()
                    )));
                }
                Ok(())
            }
            BftAction::Mint { req } => {
                let quote = self
                    .storage
                    .load_deposit(&req.quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("mint quote {}", req.quote_id)))?;
                let req_hash = hash_mint_request(req);
                if quote.state == MintQuoteState::Issued {
                    if quote.issued_request_hash == Some(req_hash) {
                        return Ok(());
                    }
                    return Err(FedError::Conflict(
                        "mint quote already issued with different outputs".into(),
                    ));
                }
                if quote.state != MintQuoteState::Paid {
                    return Err(FedError::QuoteNotPaid(quote.state));
                }
                if req.tree_id != state.active_tree_id {
                    return Err(FedError::InvalidRequest(format!(
                        "mint tree_id {} != active_tree_id {}",
                        req.tree_id, state.active_tree_id
                    )));
                }
                let _ = validate_and_compute_mint_commitments(
                    &self.federation_id,
                    req.tree_id,
                    quote.credited_grains,
                    &req.outputs,
                )?;
                Ok(())
            }
            BftAction::Swap { req } => {
                validate_swap_shape(req, &self.config.fees, &self.config.limits)?;
                let req_hash = hash_swap_request(req);
                if let Some(cached) = self.storage.load_swap_idempotency(
                    &req.request_id,
                    req.in_tree_id,
                    &req.nullifiers[0],
                )? {
                    if cached.request_hash == req_hash {
                        return Ok(());
                    }
                    return Err(FedError::Conflict("swap idempotency conflict".into()));
                }
                if req.out_tree_id != state.active_tree_id {
                    return Err(FedError::InvalidRequest(format!(
                        "out_tree_id {} != active_tree_id {}",
                        req.out_tree_id, state.active_tree_id
                    )));
                }
                let in_meta = self
                    .storage
                    .load_tree_meta(req.in_tree_id)?
                    .ok_or_else(|| FedError::NotFound(format!("in_tree_id {}", req.in_tree_id)))?;
                if in_meta.state == TreeState::Pruned {
                    return Err(FedError::PrunedTree(req.in_tree_id));
                }
                if !in_meta.is_valid_anchor_root(&req.anchor_root) {
                    return Err(FedError::InvalidAnchorRoot(req.in_tree_id));
                }
                let states = self
                    .storage
                    .check_nullifier_states(req.in_tree_id, &req.nullifiers)?;
                for st in states {
                    match st {
                        scruple_cash_core::NullifierState::Unspent => {}
                        scruple_cash_core::NullifierState::Spent => {
                            return Err(FedError::NullifierAlreadySpent);
                        }
                        scruple_cash_core::NullifierState::Pending => {
                            return Err(FedError::NullifierPending);
                        }
                        scruple_cash_core::NullifierState::Pruned => {
                            return Err(FedError::PrunedTree(req.in_tree_id));
                        }
                    }
                }
                verify_input_locks(
                    &self.federation_id,
                    req.in_tree_id,
                    req.out_tree_id,
                    &req.nullifiers,
                    &req.out_commitments,
                    &req.in_lock_hashes,
                    0,
                    req.fee,
                    &req.bind_digest,
                    &req.lock_witnesses,
                    proposal_ts,
                )?;
                Ok(())
            }
            BftAction::CreateMeltQuote {
                quote_id,
                req,
                fee_reserve_grains,
                created_unix,
                expiry_unix,
            } => {
                if quote_id.trim().is_empty() {
                    return Err(FedError::InvalidRequest("empty melt quote_id".into()));
                }
                if self.storage.load_melt(quote_id)?.is_some() {
                    return Err(FedError::Conflict(format!(
                        "melt quote {quote_id} already exists"
                    )));
                }
                if !is_replay && self.config.max_active_unpaid_melt_quotes > 0 {
                    let active_unpaid = self
                        .storage
                        .count_active_unpaid_melts(state.epoch_timestamp)?;
                    if active_unpaid >= self.config.max_active_unpaid_melt_quotes {
                        return Err(FedError::PolicyViolation(format!(
                            "active unpaid melt quote cap reached ({active_unpaid}/{})",
                            self.config.max_active_unpaid_melt_quotes
                        )));
                    }
                }
                let _ = parse_bech32m_for_network(&req.address, self.config.network)?;
                if req.amount_grains < self.config.limits.min_melt_grains.max(DUST_FLOOR)
                    || req.amount_grains > self.config.limits.max_melt_grains
                {
                    return Err(FedError::InvalidRequest("melt amount out of bounds".into()));
                }
                let min_reserve = match req.speed {
                    MeltSpeed::Batched => self.config.fees.min_melt_fee_reserve_grains,
                    MeltSpeed::Immediate => self
                        .config
                        .fees
                        .min_melt_fee_reserve_grains
                        .saturating_mul(2),
                };
                if *fee_reserve_grains < min_reserve {
                    return Err(FedError::InvalidRequest(format!(
                        "fee_reserve_grains {fee_reserve_grains} < minimum {min_reserve}"
                    )));
                }
                if *created_unix != state.epoch_timestamp {
                    return Err(FedError::InvalidRequest(format!(
                        "melt quote created_unix {created_unix} != current consensus timestamp {}",
                        state.epoch_timestamp
                    )));
                }
                if expiry_unix < created_unix {
                    return Err(FedError::InvalidRequest(
                        "melt quote expiry < created".into(),
                    ));
                }
                if expiry_unix.saturating_sub(*created_unix) > self.config.melt_quote_ttl_secs {
                    return Err(FedError::PolicyViolation(format!(
                        "melt quote TTL {}s exceeds melt_quote_ttl_secs {}s",
                        expiry_unix.saturating_sub(*created_unix),
                        self.config.melt_quote_ttl_secs
                    )));
                }
                Ok(())
            }
            BftAction::Melt { req } => {
                validate_melt_shape(req, &self.config.limits)?;
                let req_hash = hash_melt_request(req);
                if let Some(cached) = self.storage.load_melt_idempotency(
                    &req.request_id,
                    req.in_tree_id,
                    &req.nullifiers[0],
                )? {
                    if cached.request_hash == req_hash {
                        return Ok(());
                    }
                    return Err(FedError::Conflict("melt idempotency conflict".into()));
                }
                let quote = self
                    .storage
                    .load_melt(&req.quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt quote {}", req.quote_id)))?;
                if quote.state == MeltState::Expired {
                    return Err(FedError::QuoteExpired);
                }
                if quote.state != MeltState::Unpaid {
                    return Err(FedError::Conflict(format!(
                        "melt quote {} already in state {:?}",
                        req.quote_id, quote.state
                    )));
                }
                if proposal_ts > quote.expiry_unix {
                    return Err(FedError::QuoteExpired);
                }
                if req.out_tree_id != state.active_tree_id {
                    return Err(FedError::InvalidRequest(format!(
                        "out_tree_id {} != active_tree_id {}",
                        req.out_tree_id, state.active_tree_id
                    )));
                }
                let in_meta = self
                    .storage
                    .load_tree_meta(req.in_tree_id)?
                    .ok_or_else(|| FedError::NotFound(format!("in_tree_id {}", req.in_tree_id)))?;
                if in_meta.state == TreeState::Pruned {
                    return Err(FedError::PrunedTree(req.in_tree_id));
                }
                if !in_meta.is_valid_anchor_root(&req.anchor_root) {
                    return Err(FedError::InvalidAnchorRoot(req.in_tree_id));
                }
                let states = self
                    .storage
                    .check_nullifier_states(req.in_tree_id, &req.nullifiers)?;
                for st in states {
                    match st {
                        scruple_cash_core::NullifierState::Unspent => {}
                        scruple_cash_core::NullifierState::Spent => {
                            return Err(FedError::NullifierAlreadySpent);
                        }
                        scruple_cash_core::NullifierState::Pending => {
                            return Err(FedError::NullifierPending);
                        }
                        scruple_cash_core::NullifierState::Pruned => {
                            return Err(FedError::PrunedTree(req.in_tree_id));
                        }
                    }
                }
                let melt_amount = quote
                    .payout_amount_grains
                    .checked_add(quote.fee_reserve_grains)
                    .ok_or_else(|| FedError::InvalidRequest("melt_amount overflow".into()))?;
                verify_input_locks(
                    &self.federation_id,
                    req.in_tree_id,
                    req.out_tree_id,
                    &req.nullifiers,
                    &req.out_commitments,
                    &req.in_lock_hashes,
                    melt_amount,
                    req.fee,
                    &req.bind_digest,
                    &req.lock_witnesses,
                    proposal_ts,
                )?;
                Ok(())
            }
            BftAction::ProposeMeltBatch {
                batch_id,
                melt_quote_ids,
                inputs,
                outputs,
                fee_grains,
                change_amount_grains,
                change_out_index,
                unsigned_tx_bytes,
                l1_txid,
            } => {
                if batch_id.trim().is_empty() {
                    return Err(FedError::InvalidRequest("empty batch_id".into()));
                }
                if self.storage.load_melt_batch(batch_id)?.is_some() {
                    return Err(FedError::Conflict(format!(
                        "melt batch {batch_id} already exists"
                    )));
                }
                if melt_quote_ids.is_empty() || melt_quote_ids.len() > MAX_MELTS_PER_BATCH {
                    return Err(FedError::InvalidRequest(
                        "invalid melt_quote_ids count".into(),
                    ));
                }
                if inputs.is_empty() {
                    return Err(FedError::InvalidRequest(
                        "ProposeMeltBatch requires >= 1 input".into(),
                    ));
                }
                let tx = Transaction::from_bytes(unsigned_tx_bytes)?;
                if tx.txid() != *l1_txid {
                    return Err(FedError::InvalidRequest(
                        "ProposeMeltBatch l1_txid != unsigned_tx.txid()".into(),
                    ));
                }
                if tx.outputs != *outputs {
                    return Err(FedError::InvalidRequest(
                        "ProposeMeltBatch unsigned_tx outputs mismatch".into(),
                    ));
                }
                let expected_ops: Vec<OutPoint> = inputs.iter().map(|i| i.outpoint).collect();
                if tx.inputs != expected_ops {
                    return Err(FedError::InvalidRequest(
                        "ProposeMeltBatch unsigned_tx inputs mismatch".into(),
                    ));
                }
                // C4: Enforce canonical Scruple L1 input & output ordering!
                if !tx.inputs.windows(2).all(|w| w[0] < w[1]) {
                    return Err(FedError::PolicyViolation(
                        "ProposeMeltBatch inputs must be sorted strictly ascending by OutPoint"
                            .into(),
                    ));
                }
                if !tx.outputs.windows(2).all(|w| w[0] <= w[1]) {
                    return Err(FedError::PolicyViolation(
                        "ProposeMeltBatch outputs must be canonically sorted".into(),
                    ));
                }

                let mut seen_qids = BTreeSet::new();
                let mut approved = Vec::with_capacity(melt_quote_ids.len());
                let mut expected_payouts: BTreeMap<(u8, Hash32, u64), usize> = BTreeMap::new();
                let mut total_payout = 0u64;
                let mut total_fee_reserve = 0u64;
                for qid in melt_quote_ids {
                    if !seen_qids.insert(qid.as_str()) {
                        return Err(FedError::InvalidRequest(
                            "duplicate quote_id in ProposeMeltBatch".into(),
                        ));
                    }
                    let m = self
                        .storage
                        .load_melt(qid)?
                        .ok_or_else(|| FedError::NotFound(format!("melt quote {qid}")))?;
                    if !matches!(m.state, MeltState::Pending | MeltState::AwaitingRefill)
                        || m.batch_id.is_some()
                    {
                        return Err(FedError::Conflict(format!(
                            "melt {qid} not eligible for batching (state={:?}, batch={:?})",
                            m.state, m.batch_id
                        )));
                    }
                    let in_tree = m.in_tree_id.ok_or_else(|| {
                        FedError::PolicyViolation(format!("melt {qid} missing in_tree_id"))
                    })?;
                    let locked = self.storage.all_nullifiers_pending_for_quote(
                        in_tree,
                        &m.nullifiers,
                        &m.quote_id,
                    )?;
                    total_payout = total_payout
                        .checked_add(m.payout_amount_grains)
                        .ok_or_else(|| FedError::InvalidRequest("payout sum overflow".into()))?;
                    total_fee_reserve = total_fee_reserve
                        .checked_add(m.fee_reserve_grains)
                        .ok_or_else(|| {
                            FedError::InvalidRequest("fee_reserve sum overflow".into())
                        })?;
                    *expected_payouts
                        .entry((
                            m.recipient_addr_version,
                            m.recipient_addr_hash,
                            m.payout_amount_grains,
                        ))
                        .or_insert(0) += 1;
                    approved.push(ApprovedMeltPayout {
                        quote_id: m.quote_id,
                        recipient_addr_version: m.recipient_addr_version,
                        recipient_addr_hash: m.recipient_addr_hash,
                        payout_amount_grains: m.payout_amount_grains,
                        fee_reserve_grains: m.fee_reserve_grains,
                        bind_digest: m.bind_digest,
                        nullifiers_locked: locked,
                    });
                }

                // H1 + C3D: Verify distinct inputs, Hot Payout Pool ownership, and (when not replaying)
                // that every input OutPoint genuinely exists in VAULT_UTXOS_TABLE (or live L1 RPC),
                // matches exact amount and addr_hash, is mature, and has `reserved_by_batch.is_none()`.
                let local_utxos: BTreeMap<OutPoint, VaultUtxoRecord> = if !is_replay {
                    self.storage
                        .list_vault_utxos()?
                        .into_iter()
                        .map(|u| (u.outpoint, u))
                        .collect()
                } else {
                    BTreeMap::new()
                };
                let active_reservations = if !is_replay {
                    self.active_utxo_reservations()?
                } else {
                    BTreeMap::new()
                };
                let deposit_addrs = if !is_replay {
                    self.storage.deposit_addr_hashes()?
                } else {
                    BTreeSet::new()
                };
                let mut seen_outpoints = BTreeSet::new();
                let mut total_in = 0u64;
                for inp in inputs {
                    if !seen_outpoints.insert(inp.outpoint) {
                        return Err(FedError::PolicyViolation(
                            "ProposeMeltBatch contains duplicate input OutPoint".into(),
                        ));
                    }
                    let derived = guard
                        .vault_keys
                        .lookup_by_hash(&inp.utxo.output.addr_hash)
                        .ok_or_else(|| {
                            FedError::PolicyViolation(
                                "ProposeMeltBatch input not in vault address set".into(),
                            )
                        })?;
                    if derived.tier != VaultTier::HotPayoutPool {
                        return Err(FedError::PolicyViolation(
                            "ProposeMeltBatch input is not in Hot Payout Pool".into(),
                        ));
                    }
                    if !is_replay {
                        if self.is_uncredited_deposit_outpoint(
                            &deposit_addrs,
                            derived.index,
                            &inp.utxo.output.addr_hash,
                            &inp.utxo.txid,
                            inp.outpoint.out_index,
                        )? {
                            return Err(FedError::PolicyViolation(
                                "ProposeMeltBatch cannot spend uncredited user deposit UTXO".into(),
                            ));
                        }
                        if active_reservations.contains_key(&inp.outpoint) {
                            return Err(FedError::PolicyViolation(
                                "ProposeMeltBatch input OutPoint is already reserved by an active batch".into(),
                            ));
                        }
                        if let Some(rec) = local_utxos.get(&inp.outpoint) {
                            if rec.tier != VaultTier::HotPayoutPool
                                || !rec.mature
                                || rec.reserved_by_batch.is_some()
                                || rec.utxo.output.amount != inp.utxo.output.amount
                                || rec.utxo.output.addr_hash != inp.utxo.output.addr_hash
                                || rec.utxo.output.addr_version != inp.utxo.output.addr_version
                            {
                                return Err(FedError::PolicyViolation(
                                    "ProposeMeltBatch input UTXO does not match mature unreserved VAULT_UTXOS_TABLE record".into(),
                                ));
                            }
                        } else {
                            let live_ok = self
                                .rpc
                                .utxos(std::slice::from_ref(&derived.addr_hash))?
                                .into_iter()
                                .any(|u| {
                                    u.outpoint == inp.outpoint
                                        && u.mature
                                        && u.utxo.output.amount == inp.utxo.output.amount
                                        && u.utxo.output.addr_hash == inp.utxo.output.addr_hash
                                        && u.utxo.output.addr_version
                                            == inp.utxo.output.addr_version
                                });
                            if !live_ok {
                                return Err(FedError::PolicyViolation(
                                    "ProposeMeltBatch input OutPoint not found as mature UTXO in VAULT_UTXOS_TABLE or live L1 RPC".into(),
                                ));
                            }
                        }
                    }
                    total_in = total_in
                        .checked_add(inp.utxo.output.amount)
                        .ok_or_else(|| FedError::InvalidRequest("input sum overflow".into()))?;
                }

                // Verify outputs match approved melt payouts + optional Hot Pool change output.
                let mut total_out = 0u64;
                let mut saw_change = false;
                for (idx, out) in outputs.iter().enumerate() {
                    total_out = total_out
                        .checked_add(out.amount)
                        .ok_or_else(|| FedError::InvalidRequest("output sum overflow".into()))?;
                    if *change_out_index == Some(idx as u32) {
                        if out.amount != *change_amount_grains || out.amount < DUST_FLOOR {
                            return Err(FedError::PolicyViolation(
                                "invalid change output amount".into(),
                            ));
                        }
                        // C2: Change MUST return strictly to reserved Hot Payout Pool index 0 and
                        // NEVER to any deposit quote address in FED_DEPOSITS_TABLE!
                        if out.addr_version != ADDR_VERSION_MULTISIG_SQISIGN_L1
                            || !guard
                                .vault_keys
                                .lookup_by_hash(&out.addr_hash)
                                .is_some_and(|d| d.tier == VaultTier::HotPayoutPool && d.index == 0)
                            || self.storage.has_deposit_with_addr_hash(&out.addr_hash)?
                        {
                            return Err(FedError::PolicyViolation(
                                "change output must be reserved Hot Payout Pool index 0".into(),
                            ));
                        }
                        saw_change = true;
                        continue;
                    }
                    let key = (out.addr_version, out.addr_hash, out.amount);
                    let cnt = expected_payouts.get_mut(&key).ok_or_else(|| {
                        FedError::PolicyViolation("unauthorized payout output in melt batch".into())
                    })?;
                    if *cnt == 0 {
                        return Err(FedError::PolicyViolation(
                            "duplicate unauthorized payout output in melt batch".into(),
                        ));
                    }
                    *cnt -= 1;
                }
                if expected_payouts.values().any(|&c| c != 0) {
                    return Err(FedError::PolicyViolation(
                        "ProposeMeltBatch missing expected melt payout output".into(),
                    ));
                }
                if change_out_index.is_some() && !saw_change {
                    return Err(FedError::InvalidRequest(
                        "change_out_index out of bounds".into(),
                    ));
                }
                if change_out_index.is_none() && *change_amount_grains != 0 {
                    return Err(FedError::InvalidRequest(
                        "change_out_index is None but change_amount_grains != 0".into(),
                    ));
                }
                self.validate_melt_batch_fee_and_change(
                    inputs.len(),
                    melt_quote_ids.len(),
                    total_in,
                    total_out,
                    total_payout,
                    total_fee_reserve,
                    *fee_grains,
                    *change_amount_grains,
                    saw_change,
                )?;

                if !is_replay {
                    let conservation = precomputed_conservation.ok_or_else(|| {
                        FedError::Storage(
                            "missing off-lock conservation inputs for ProposeMeltBatch".into(),
                        )
                    })?;
                    guard.hot_signer.check_melt_batch_policy(
                        proposal_ts,
                        conservation,
                        &approved,
                        true,
                    )?;
                }
                Ok(())
            }
            BftAction::MarkMeltBroadcast { batch_id, l1_txid } => {
                let batch = self
                    .storage
                    .load_melt_batch(batch_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
                if batch.l1_txid != *l1_txid {
                    return Err(FedError::InvalidRequest(
                        "MarkMeltBroadcast l1_txid mismatch".into(),
                    ));
                }
                if !matches!(
                    batch.state,
                    MeltBatchState::Broadcasting | MeltBatchState::Broadcast
                ) {
                    return Err(FedError::Conflict(format!(
                        "cannot mark batch {batch_id} broadcast from state {:?}",
                        batch.state
                    )));
                }
                Ok(())
            }
            BftAction::ConfirmMeltBatch {
                batch_id,
                confirmations,
                observations,
            } => {
                let batch = self
                    .storage
                    .load_melt_batch(batch_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
                if !matches!(
                    batch.state,
                    MeltBatchState::Broadcasting
                        | MeltBatchState::Broadcast
                        | MeltBatchState::Invalidating
                ) {
                    return Err(FedError::Conflict(format!(
                        "melt batch {batch_id} already in terminal state {:?}",
                        batch.state
                    )));
                }
                if *confirmations < std_confs {
                    return Err(FedError::PolicyViolation(format!(
                        "ConfirmMeltBatch confirmations {confirmations} < standard_confirmations {std_confs}"
                    )));
                }
                self.verify_tx_confirm_quorum(&batch.l1_txid, std_confs, observations)
            }
            BftAction::ProposeAntiZombieSweep {
                batch_id,
                invalidation_txid,
                inputs,
                outputs,
                fee_grains,
                unsigned_tx_bytes,
                unconfirmed_observations,
            } => {
                let batch = self
                    .storage
                    .load_melt_batch(batch_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
                if !matches!(
                    batch.state,
                    MeltBatchState::Broadcasting | MeltBatchState::Broadcast
                ) {
                    return Err(FedError::Conflict(format!(
                        "cannot propose anti-zombie sweep for batch {batch_id} in state {:?}",
                        batch.state
                    )));
                }
                // C3C: Enforce mandatory melt timeout AND `>= M` guardian observations confirming
                // the original `batch.l1_txid` is unconfirmed (`confirmations == 0`).
                if proposal_ts.saturating_sub(batch.broadcast_epoch_ts)
                    < self.config.l1_policy.melt_timeout_secs
                {
                    return Err(FedError::PolicyViolation(format!(
                        "ProposeAntiZombieSweep rejected before melt_timeout_secs ({}s elapsed < {}s required)",
                        proposal_ts.saturating_sub(batch.broadcast_epoch_ts),
                        self.config.l1_policy.melt_timeout_secs
                    )));
                }
                self.verify_tx_unconfirmed_quorum(&batch.l1_txid, unconfirmed_observations)?;

                let first_batch_inp = batch
                    .spent_inputs
                    .first()
                    .ok_or_else(|| FedError::Storage("melt batch missing spent_inputs".into()))?;
                // C3C: Extra inputs are permitted ONLY if `first_batch_inp` alone cannot cover
                // `single_input_est_fee + DUST_FLOOR`.
                let single_input_est_fee = crate::vault::estimate_multisig_tx_fee(
                    1,
                    1,
                    self.config.threshold,
                    self.config.guardians.len() as u8,
                    &self.config.hot_signer_policy,
                )
                .max(self.config.hot_signer_policy.min_tx_fee_grains);
                if inputs.len() > 1
                    && first_batch_inp.utxo.output.amount
                        >= single_input_est_fee.saturating_add(DUST_FLOOR)
                {
                    return Err(FedError::PolicyViolation(
                        "ProposeAntiZombieSweep extra inputs forbidden when first input covers fee + DUST_FLOOR".into(),
                    ));
                }
                // C4: Enforce that inputs contain `batch.spent_inputs[0]` and are sorted strictly
                // ascending by OutPoint for Scruple L1 consensus validity.
                if inputs.is_empty() || !inputs.iter().any(|i| i == first_batch_inp) {
                    return Err(FedError::PolicyViolation(
                        "ProposeAntiZombieSweep inputs must include batch.spent_inputs[0]".into(),
                    ));
                }
                if !inputs.windows(2).all(|w| w[0].outpoint < w[1].outpoint) {
                    return Err(FedError::PolicyViolation(
                        "ProposeAntiZombieSweep inputs must be sorted strictly ascending by OutPoint"
                            .into(),
                    ));
                }
                if outputs.len() != 1 {
                    return Err(FedError::PolicyViolation(
                        "ProposeAntiZombieSweep must have exactly 1 Hot Pool self-spend output"
                            .into(),
                    ));
                }
                // C2: Sweep destination MUST be reserved Hot Payout Pool index 0 and NEVER a deposit quote address.
                let dest = &outputs[0];
                if dest.addr_version != ADDR_VERSION_MULTISIG_SQISIGN_L1
                    || dest.amount < DUST_FLOOR
                    || !guard
                        .vault_keys
                        .lookup_by_hash(&dest.addr_hash)
                        .is_some_and(|d| d.tier == VaultTier::HotPayoutPool && d.index == 0)
                    || self.storage.has_deposit_with_addr_hash(&dest.addr_hash)?
                {
                    return Err(FedError::PolicyViolation(
                        "ProposeAntiZombieSweep destination must be reserved Hot Payout Pool index 0"
                            .into(),
                    ));
                }
                let (local_utxos, active_res): (
                    BTreeMap<OutPoint, VaultUtxoRecord>,
                    BTreeMap<OutPoint, String>,
                ) = if !is_replay && inputs.len() > 1 {
                    (
                        self.storage
                            .list_vault_utxos()?
                            .into_iter()
                            .map(|u| (u.outpoint, u))
                            .collect(),
                        self.active_utxo_reservations()?,
                    )
                } else {
                    (BTreeMap::new(), BTreeMap::new())
                };
                let mut seen_ops = BTreeSet::new();
                let mut total_in = 0u64;
                let deposit_addrs = if !is_replay {
                    self.storage.deposit_addr_hashes()?
                } else {
                    BTreeSet::new()
                };
                for inp in inputs {
                    if !seen_ops.insert(inp.outpoint) {
                        return Err(FedError::PolicyViolation(
                            "ProposeAntiZombieSweep contains duplicate input".into(),
                        ));
                    }
                    let derived = guard
                        .vault_keys
                        .lookup_by_hash(&inp.utxo.output.addr_hash)
                        .ok_or_else(|| {
                            FedError::PolicyViolation(
                                "ProposeAntiZombieSweep input not in vault".into(),
                            )
                        })?;
                    if derived.tier != VaultTier::HotPayoutPool {
                        return Err(FedError::PolicyViolation(
                            "ProposeAntiZombieSweep input is not in Hot Payout Pool".into(),
                        ));
                    }
                    if !is_replay && inp.outpoint != first_batch_inp.outpoint {
                        if self.is_uncredited_deposit_outpoint(
                            &deposit_addrs,
                            derived.index,
                            &inp.utxo.output.addr_hash,
                            &inp.utxo.txid,
                            inp.outpoint.out_index,
                        )? {
                            return Err(FedError::PolicyViolation(
                                "ProposeAntiZombieSweep extra input cannot spend uncredited user deposit UTXO"
                                    .into(),
                            ));
                        }
                        let rec = local_utxos.get(&inp.outpoint).ok_or_else(|| {
                            FedError::PolicyViolation(
                                "ProposeAntiZombieSweep extra input not found in VAULT_UTXOS_TABLE"
                                    .into(),
                            )
                        })?;
                        if !rec.mature
                            || rec.reserved_by_batch.is_some()
                            || active_res.contains_key(&inp.outpoint)
                            || rec.utxo.output.amount != inp.utxo.output.amount
                            || rec.utxo.output.addr_hash != inp.utxo.output.addr_hash
                            || rec.utxo.output.addr_version != inp.utxo.output.addr_version
                        {
                            return Err(FedError::PolicyViolation(
                                "ProposeAntiZombieSweep extra input mismatch, immature, or reserved"
                                    .into(),
                            ));
                        }
                    }
                    total_in = total_in
                        .checked_add(inp.utxo.output.amount)
                        .ok_or_else(|| FedError::InvalidRequest("input sum overflow".into()))?;
                }
                let tx = Transaction::from_bytes(unsigned_tx_bytes)?;
                if tx.txid() != *invalidation_txid {
                    return Err(FedError::InvalidRequest(
                        "ProposeAntiZombieSweep invalidation_txid != unsigned_tx.txid()".into(),
                    ));
                }
                let expected_ops: Vec<OutPoint> = inputs.iter().map(|i| i.outpoint).collect();
                if tx.inputs != expected_ops || tx.outputs != *outputs {
                    return Err(FedError::InvalidRequest(
                        "ProposeAntiZombieSweep unsigned_tx inputs/outputs mismatch".into(),
                    ));
                }
                if total_in != dest.amount.saturating_add(*fee_grains) {
                    return Err(FedError::PolicyViolation(
                        "ProposeAntiZombieSweep conservation mismatch".into(),
                    ));
                }
                let est_fee = crate::vault::estimate_multisig_tx_fee(
                    inputs.len(),
                    1,
                    self.config.threshold,
                    self.config.guardians.len() as u8,
                    &self.config.hot_signer_policy,
                )
                .max(self.config.hot_signer_policy.min_tx_fee_grains);
                if *fee_grains > est_fee.saturating_add(DUST_FLOOR) {
                    return Err(FedError::PolicyViolation(format!(
                        "ProposeAntiZombieSweep fee_grains {fee_grains} exceeds bound {}",
                        est_fee.saturating_add(DUST_FLOOR)
                    )));
                }
                Ok(())
            }
            BftAction::RefundMeltBatch {
                batch_id,
                invalidation_txid,
                observations,
            } => {
                // C1: RefundMeltBatch MUST bind strictly to a BFT-committed anti-zombie sweep
                // (`batch.state == Invalidating` AND `batch.invalidation_txid == Some(invalidation_txid)`),
                // preventing any Byzantine leader from replaying unrelated confirmed L1 txids!
                let batch = self
                    .storage
                    .load_melt_batch(batch_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
                if batch.state != MeltBatchState::Invalidating {
                    return Err(FedError::PolicyViolation(format!(
                        "RefundMeltBatch requires batch {batch_id} to be in Invalidating state (got {:?}); propose anti-zombie sweep first",
                        batch.state
                    )));
                }
                if batch.invalidation_txid != Some(*invalidation_txid) {
                    return Err(FedError::PolicyViolation(format!(
                        "RefundMeltBatch invalidation_txid {} does not match committed batch invalidation_txid {:?}",
                        hex::encode(invalidation_txid),
                        batch.invalidation_txid.map(hex::encode)
                    )));
                }
                self.verify_tx_confirm_quorum(invalidation_txid, std_confs, observations)
            }
            BftAction::AdvanceClock {
                epoch_timestamp,
                samples,
            } => {
                if samples.len() > self.quorum.guardians.len() {
                    return Err(FedError::Quorum(format!(
                        "AdvanceClock samples length {} exceeds guardian count {}",
                        samples.len(),
                        self.quorum.guardians.len()
                    )));
                }
                let mut seen = BTreeSet::new();
                let mut valid_timestamps = Vec::new();
                for (gid, ts, sig) in samples {
                    if seen.contains(gid) {
                        continue;
                    }
                    // C4: Clock samples are bound strictly to `proposal_epoch_seq` (no cross-epoch replay!).
                    let digest =
                        clock_sample_digest(&self.federation_id, proposal_epoch_seq, *gid, *ts);
                    if self.quorum.verify_single_sig(*gid, &digest, sig).is_ok() {
                        seen.insert(*gid);
                        valid_timestamps.push(*ts);
                    }
                }
                if valid_timestamps.len() < self.quorum.threshold as usize {
                    return Err(FedError::Quorum(format!(
                        "AdvanceClock requires >= {} valid guardian clock samples, got {}",
                        self.quorum.threshold,
                        valid_timestamps.len()
                    )));
                }
                let mut sim_clock =
                    ConsensusClock::new(state.epoch_timestamp, self.config.max_clock_step_secs);
                let expected_ts = sim_clock.advance(&valid_timestamps, self.quorum.threshold)?;
                if *epoch_timestamp != expected_ts {
                    return Err(FedError::InvalidRequest(format!(
                        "AdvanceClock epoch_timestamp {epoch_timestamp} != deterministic median {expected_ts}"
                    )));
                }
                Ok(())
            }
            BftAction::RotateTree { force, gov_cert } => {
                if *force {
                    let cert = gov_cert.as_ref().ok_or_else(|| {
                        FedError::PolicyViolation(
                            "RotateTree { force: true } requires an operator-quorum GovernanceCert"
                                .into(),
                        )
                    })?;
                    cert.verify(
                        &self.quorum,
                        &self.federation_id,
                        GovernanceActionKind::ForceRotateTree,
                        &GovernanceCert::payload_hash_force_rotate_tree(),
                        proposal_epoch_seq,
                    )?;
                    if self.storage.is_gov_cert_used(&cert.digest())? {
                        return Err(FedError::InvalidRequest(
                            "governance certificate already used".into(),
                        ));
                    }
                    let wtx = self.storage.begin_write()?;
                    let has_inflight = FedStorage::has_inflight_melts_targeting_tree_in_wtx(
                        &wtx,
                        state.active_tree_id,
                    )?;
                    drop(wtx);
                    if has_inflight {
                        return Err(FedError::Conflict(format!(
                            "cannot rotate active tree {} while in-flight melts target it",
                            state.active_tree_id
                        )));
                    }
                }
                Ok(())
            }
            BftAction::PruneTree { tree_id, gov_cert } => {
                gov_cert.verify(
                    &self.quorum,
                    &self.federation_id,
                    GovernanceActionKind::PruneTree,
                    &GovernanceCert::payload_hash_prune_tree(*tree_id),
                    proposal_epoch_seq,
                )?;
                if self.storage.is_gov_cert_used(&gov_cert.digest())? {
                    return Err(FedError::InvalidRequest(
                        "governance certificate already used".into(),
                    ));
                }
                let meta = self
                    .storage
                    .load_tree_meta(*tree_id)?
                    .ok_or_else(|| FedError::NotFound(format!("merkle tree {tree_id}")))?;
                if meta.state != TreeState::Retired {
                    return Err(FedError::InvalidRequest(format!(
                        "tree {tree_id} is {:?}; only RETIRED trees can be pruned",
                        meta.state
                    )));
                }
                let sunset = meta.sunset_unix.unwrap_or(u64::MAX);
                if proposal_ts < sunset {
                    return Err(FedError::PolicyViolation(format!(
                        "cannot prune tree {tree_id} before sunset_unix {sunset}"
                    )));
                }
                if self.storage.has_pending_nullifiers_for_tree(*tree_id)? {
                    return Err(FedError::Conflict(format!(
                        "tree {tree_id} still has pending melt nullifiers"
                    )));
                }
                Ok(())
            }
            BftAction::EnterMigrating {
                target_fed_id,
                deadline_unix,
                gov_cert,
            } => {
                gov_cert.verify(
                    &self.quorum,
                    &self.federation_id,
                    GovernanceActionKind::EnterMigrating,
                    &GovernanceCert::payload_hash_enter_migrating(target_fed_id, *deadline_unix),
                    proposal_epoch_seq,
                )?;
                if self.storage.is_gov_cert_used(&gov_cert.digest())? {
                    return Err(FedError::InvalidRequest(
                        "governance certificate already used".into(),
                    ));
                }
                if *target_fed_id == self.federation_id {
                    return Err(FedError::InvalidRequest(
                        "migration_target_fed_id cannot equal current federation_id".into(),
                    ));
                }
                if self.config.network == Network::Mainnet {
                    let min_deadline = proposal_ts.saturating_add(MIN_MAINNET_MIGRATION_GRACE_SECS);
                    if *deadline_unix < min_deadline {
                        return Err(FedError::PolicyViolation(
                            "Mainnet guardian rotation requires >= 90-day migration grace period"
                                .into(),
                        ));
                    }
                }
                Ok(())
            }
            BftAction::ResetCircuitBreaker { gov_cert } => {
                gov_cert.verify(
                    &self.quorum,
                    &self.federation_id,
                    GovernanceActionKind::ResetCircuitBreaker,
                    &GovernanceCert::payload_hash_reset_circuit_breaker(),
                    proposal_epoch_seq,
                )?;
                if self.storage.is_gov_cert_used(&gov_cert.digest())? {
                    return Err(FedError::InvalidRequest(
                        "governance certificate already used".into(),
                    ));
                }
                Ok(())
            }
            BftAction::ResetFastConfs { gov_cert } => {
                gov_cert.verify(
                    &self.quorum,
                    &self.federation_id,
                    GovernanceActionKind::ResetFastConfs,
                    &GovernanceCert::payload_hash_reset_fast_confs(),
                    proposal_epoch_seq,
                )?;
                if self.storage.is_gov_cert_used(&gov_cert.digest())? {
                    return Err(FedError::InvalidRequest(
                        "governance certificate already used".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    fn verify_tx_confirm_quorum(
        &self,
        expected_txid: &Hash32,
        min_confs: u64,
        observations: &[TxConfirmObservation],
    ) -> FedResult<()> {
        if observations.len() > self.quorum.guardians.len() {
            return Err(FedError::Quorum(format!(
                "TxConfirmObservations length {} exceeds guardian count {}",
                observations.len(),
                self.quorum.guardians.len()
            )));
        }
        let mut valid_guardians = BTreeSet::new();
        for obs in observations {
            if obs.federation_id == self.federation_id
                && &obs.l1_txid == expected_txid
                && obs.confirmed
                && obs.confirmations >= min_confs
                && !valid_guardians.contains(&obs.guardian_id)
                && obs.verify(&self.quorum).is_ok()
            {
                valid_guardians.insert(obs.guardian_id);
            }
        }
        if valid_guardians.len() < self.quorum.threshold as usize {
            return Err(FedError::Quorum(format!(
                "tx {} confirmation requires >= {} distinct valid TxConfirmObservations (>= {} confs), got {}",
                hex::encode(expected_txid),
                self.quorum.threshold,
                min_confs,
                valid_guardians.len()
            )));
        }
        Ok(())
    }

    /// C3C: Verify `>= M` distinct valid guardian observations attesting that `expected_txid` is
    /// NOT confirmed on L1 (`!confirmed && confirmations == 0`).
    fn verify_tx_unconfirmed_quorum(
        &self,
        expected_txid: &Hash32,
        observations: &[TxConfirmObservation],
    ) -> FedResult<()> {
        if observations.len() > self.quorum.guardians.len() {
            return Err(FedError::Quorum(format!(
                "unconfirmed TxConfirmObservations length {} exceeds guardian count {}",
                observations.len(),
                self.quorum.guardians.len()
            )));
        }
        let mut valid_guardians = BTreeSet::new();
        for obs in observations {
            if obs.federation_id == self.federation_id
                && &obs.l1_txid == expected_txid
                && !obs.confirmed
                && obs.confirmations == 0
                && !valid_guardians.contains(&obs.guardian_id)
                && obs.verify(&self.quorum).is_ok()
            {
                valid_guardians.insert(obs.guardian_id);
            }
        }
        if valid_guardians.len() < self.quorum.threshold as usize {
            return Err(FedError::Quorum(format!(
                "ProposeAntiZombieSweep for tx {} requires >= {} distinct valid unconfirmed TxConfirmObservations (confirmations == 0), got {}",
                hex::encode(expected_txid),
                self.quorum.threshold,
                valid_guardians.len()
            )));
        }
        Ok(())
    }

    /// Deterministically apply a validated [`BftAction`] inside an open ACID `WriteTransaction`.
    /// Returns `(outcome, result_tree_id, result_leaf_count, result_anchor_root)`.
    fn apply_bft_action_in_wtx(
        &self,
        wtx: &redb::WriteTransaction,
        guard: &mut EngineMutable,
        state: &mut StoredFederationState,
        committed_epoch_seq: u64,
        action: &BftAction,
        attestation_sigs: &[GuardianSignature],
    ) -> FedResult<(BftActionOutcome, u32, u32, Hash32)> {
        let sigs_vec = attestation_sigs.to_vec();
        let active_snapshot =
            |wtx: &redb::WriteTransaction, tree_id: u32| -> FedResult<(u32, u32, Hash32)> {
                let tm = FedStorage::load_tree_meta_in_wtx(wtx, tree_id)?
                    .ok_or_else(|| FedError::Storage(format!("missing tree meta {tree_id}")))?;
                Ok((
                    tree_id,
                    tm.leaf_count,
                    tm.final_root.unwrap_or(tm.current_root),
                ))
            };

        match action {
            BftAction::CreateMintQuote {
                quote_id,
                deposit_index,
                amount_grains,
                created_unix,
                expiry_unix,
                monitor_until_unix,
                is_hot_address,
                ..
            } => {
                let tier = if *is_hot_address {
                    VaultTier::HotPayoutPool
                } else {
                    VaultTier::ColdReserve
                };
                let derived = guard.vault_keys.derive_address(tier, *deposit_index)?;
                match tier {
                    VaultTier::ColdReserve => {
                        state.next_cold_index =
                            state.next_cold_index.max(deposit_index.saturating_add(1));
                    }
                    VaultTier::HotPayoutPool => {
                        state.next_hot_index =
                            state.next_hot_index.max(deposit_index.saturating_add(1));
                    }
                }
                state.next_quote_seq = state.next_quote_seq.saturating_add(1);
                state.epoch_id += 1;

                let (required_confirmations, used_fast) = match (
                    self.config.l1_policy.fast_confirmations,
                    state.fast_confirmations_paused,
                ) {
                    (Some(fast), false)
                        if fast > 0
                            && *amount_grains <= self.config.l1_policy.fast_mint_max_grains =>
                    {
                        (fast, true)
                    }
                    _ => (self.config.l1_policy.standard_confirmations, false),
                };

                let stored = StoredDepositQuote {
                    quote_id: quote_id.clone(),
                    tier,
                    derivation_index: *deposit_index,
                    address: derived.address,
                    addr_hash: derived.addr_hash,
                    requested_amount_grains: *amount_grains,
                    credited_grains: 0,
                    confirmations: 0,
                    required_confirmations,
                    state: MintQuoteState::Unpaid,
                    created_unix: *created_unix,
                    expiry_unix: *expiry_unix,
                    monitor_until_unix: *monitor_until_unix,
                    l1_txid: None,
                    used_fast_confirmations: used_fast,
                    fast_reorg_absorbed: false,
                    issued_request_hash: None,
                    issued_response: None,
                    guardian_sigs: Vec::new(),
                    credited_l1_txids: Vec::new(),
                    additional_quote_ids: Vec::new(),
                };
                FedStorage::write_deposit_in_wtx(wtx, &stored)?;
                let (tid, lc, root) = active_snapshot(wtx, state.active_tree_id)?;
                Ok((
                    BftActionOutcome::MintQuote(stored.to_public()),
                    tid,
                    lc,
                    root,
                ))
            }
            BftAction::ConfirmDeposit {
                quote_id,
                l1_txid,
                confirmed_grains,
                confirmations,
                credited_outpoints,
                ..
            } => {
                let mut q = self
                    .storage
                    .load_deposit(quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("mint quote {quote_id}")))?;
                state.epoch_id += 1;
                let mut new_txids: Vec<Hash32> = Vec::new();
                new_txids.push(*l1_txid);
                for (txid, _) in credited_outpoints {
                    if !new_txids.contains(txid) {
                        new_txids.push(*txid);
                    }
                }
                let (primary_new_credit, supplementals) = plan_confirm_deposit_chunks(
                    &q.quote_id,
                    q.state,
                    q.credited_grains,
                    *confirmed_grains,
                    credited_outpoints,
                    self.config.limits.min_mint_grains,
                    self.config.limits.max_mint_grains,
                );
                let mut created_sups = Vec::with_capacity(supplementals.len());
                for (sup_id, chunk_grains) in supplementals {
                    let sup = StoredDepositQuote {
                        quote_id: sup_id.clone(),
                        tier: q.tier,
                        derivation_index: q.derivation_index,
                        address: q.address.clone(),
                        addr_hash: q.addr_hash,
                        requested_amount_grains: chunk_grains,
                        credited_grains: chunk_grains,
                        confirmations: *confirmations,
                        required_confirmations: self.config.l1_policy.standard_confirmations,
                        state: MintQuoteState::Paid,
                        created_unix: state.epoch_timestamp,
                        expiry_unix: q.expiry_unix,
                        monitor_until_unix: q.monitor_until_unix,
                        l1_txid: Some(*l1_txid),
                        used_fast_confirmations: false,
                        fast_reorg_absorbed: false,
                        issued_request_hash: None,
                        issued_response: None,
                        guardian_sigs: Vec::new(),
                        credited_l1_txids: new_txids.clone(),
                        additional_quote_ids: Vec::new(),
                    };
                    if !q.additional_quote_ids.contains(&sup_id) {
                        q.additional_quote_ids.push(sup_id);
                    }
                    created_sups.push(sup);
                }

                let outcome_quote = if let Some(new_credited) = primary_new_credit {
                    let was_unpaid = matches!(
                        q.state,
                        MintQuoteState::Unpaid
                            | MintQuoteState::SeenMempool
                            | MintQuoteState::Expired
                    );
                    if was_unpaid {
                        q.state = MintQuoteState::Paid;
                        q.l1_txid = Some(*l1_txid);
                        q.confirmations = *confirmations;
                        q.used_fast_confirmations =
                            *confirmations < self.config.l1_policy.standard_confirmations;
                    }
                    q.credited_grains = new_credited;
                    for txid in &new_txids {
                        if !q.credited_l1_txids.contains(txid) {
                            q.credited_l1_txids.push(*txid);
                        }
                    }
                    if !credited_outpoints.is_empty() {
                        FedStorage::mark_deposit_outpoints_credited_in_wtx(
                            wtx,
                            credited_outpoints,
                            &q.quote_id,
                        )?;
                    }
                    FedStorage::write_deposit_in_wtx(wtx, &q)?;
                    for sup in &created_sups {
                        FedStorage::write_deposit_in_wtx(wtx, sup)?;
                    }
                    q.to_public()
                } else {
                    let mark_qid = created_sups
                        .first()
                        .map(|s| s.quote_id.clone())
                        .unwrap_or_else(|| q.quote_id.clone());
                    if !credited_outpoints.is_empty() {
                        FedStorage::mark_deposit_outpoints_credited_in_wtx(
                            wtx,
                            credited_outpoints,
                            &mark_qid,
                        )?;
                    }
                    FedStorage::write_deposit_in_wtx(wtx, &q)?;
                    for sup in &created_sups {
                        FedStorage::write_deposit_in_wtx(wtx, sup)?;
                    }
                    created_sups
                        .first()
                        .map(StoredDepositQuote::to_public)
                        .unwrap_or_else(|| q.to_public())
                };
                let (tid, lc, root) = active_snapshot(wtx, state.active_tree_id)?;
                Ok((BftActionOutcome::MintQuote(outcome_quote), tid, lc, root))
            }
            BftAction::RecordFastConfReorg { quote_id, .. } => {
                let mut q = self
                    .storage
                    .load_deposit(quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("mint quote {quote_id}")))?;
                state.epoch_id += 1;
                state.fast_confirmations_paused = true;
                if q.credited_grains > state.fee_reserve_grains {
                    let _ = guard.hot_signer.trip(format!(
                        "fast-conf reorg loss ({}) exceeds fee_reserve_grains ({})",
                        q.credited_grains, state.fee_reserve_grains
                    ));
                }
                state.fee_reserve_grains =
                    state.fee_reserve_grains.saturating_sub(q.credited_grains);
                q.fast_reorg_absorbed = true;
                FedStorage::write_deposit_in_wtx(wtx, &q)?;
                let (tid, lc, root) = active_snapshot(wtx, state.active_tree_id)?;
                Ok((BftActionOutcome::Applied, tid, lc, root))
            }
            BftAction::Mint { req } => {
                let mut quote = self
                    .storage
                    .load_deposit(&req.quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("mint quote {}", req.quote_id)))?;
                let req_hash = hash_mint_request(req);
                if quote.state == MintQuoteState::Issued
                    && quote.issued_request_hash == Some(req_hash)
                {
                    if let Some(resp) = quote.issued_response {
                        state.epoch_id += 1;
                        let (tid, lc, root) = active_snapshot(wtx, state.active_tree_id)?;
                        return Ok((BftActionOutcome::MintResponse(resp), tid, lc, root));
                    }
                }
                let commitments = validate_and_compute_mint_commitments(
                    &self.federation_id,
                    req.tree_id,
                    quote.credited_grains,
                    &req.outputs,
                )?;
                let (leaf_indices, tree_meta) =
                    FedStorage::append_commitments_in_wtx(wtx, req.tree_id, &commitments)?;
                let hints_to_store: Vec<(u32, _)> = leaf_indices
                    .iter()
                    .zip(req.outputs.iter())
                    .filter_map(|(&idx, out)| out.recovery_hint.clone().map(|h| (idx, h)))
                    .collect();
                if !hints_to_store.is_empty() {
                    FedStorage::write_recovery_hints_in_wtx(wtx, req.tree_id, &hints_to_store)?;
                }

                state.epoch_id += 1;
                state.total_minted_grains = state
                    .total_minted_grains
                    .checked_add(quote.credited_grains)
                    .ok_or_else(|| FedError::Storage("total_minted_grains overflow".into()))?;

                let resp = MintResponse {
                    quote_id: req.quote_id.clone(),
                    tree_id: req.tree_id,
                    leaf_indices,
                    new_root: tree_meta.current_root,
                    epoch_id: state.epoch_id,
                    epoch_timestamp: state.epoch_timestamp,
                    guardian_sigs: sigs_vec,
                };
                quote.state = MintQuoteState::Issued;
                quote.issued_request_hash = Some(req_hash);
                quote.issued_response = Some(resp.clone());
                FedStorage::write_deposit_in_wtx(wtx, &quote)?;
                self.maybe_rotate_tree_in_wtx(wtx, state, &tree_meta, false)?;
                Ok((
                    BftActionOutcome::MintResponse(resp),
                    req.tree_id,
                    tree_meta.leaf_count,
                    tree_meta.current_root,
                ))
            }
            BftAction::Swap { req } => {
                let req_hash = hash_swap_request(req);
                if let Some(cached) = self.storage.load_swap_idempotency(
                    &req.request_id,
                    req.in_tree_id,
                    &req.nullifiers[0],
                )? {
                    if cached.request_hash == req_hash {
                        state.epoch_id += 1;
                        let (tid, lc, root) = active_snapshot(wtx, state.active_tree_id)?;
                        return Ok((
                            BftActionOutcome::SwapResponse(cached.response),
                            tid,
                            lc,
                            root,
                        ));
                    }
                }
                FedStorage::ensure_nullifiers_unspent_in_wtx(wtx, req.in_tree_id, &req.nullifiers)?;
                state.epoch_id += 1;
                FedStorage::mark_nullifiers_spent_in_wtx(
                    wtx,
                    req.in_tree_id,
                    &req.nullifiers,
                    state.epoch_id,
                )?;
                let (leaf_indices, out_meta) = if req.out_commitments.is_empty() {
                    let meta = FedStorage::load_tree_meta_in_wtx(wtx, req.out_tree_id)?
                        .ok_or_else(|| FedError::NotFound(format!("tree {}", req.out_tree_id)))?;
                    (Vec::new(), meta)
                } else {
                    FedStorage::append_commitments_in_wtx(
                        wtx,
                        req.out_tree_id,
                        &req.out_commitments,
                    )?
                };
                if !req.recovery_hints.is_empty() {
                    let hint_pairs: Vec<(u32, _)> = leaf_indices
                        .iter()
                        .zip(req.recovery_hints.iter())
                        .map(|(&idx, h)| (idx, h.clone()))
                        .collect();
                    FedStorage::write_recovery_hints_in_wtx(wtx, req.out_tree_id, &hint_pairs)?;
                }
                state.total_swap_fees_grains = state.total_swap_fees_grains.saturating_add(req.fee);
                state.fee_reserve_grains = state.fee_reserve_grains.saturating_add(req.fee);

                let resp = SwapResponse {
                    request_id: req.request_id.clone(),
                    out_tree_id: req.out_tree_id,
                    leaf_indices,
                    new_root: out_meta.current_root,
                    epoch_id: state.epoch_id,
                    epoch_timestamp: state.epoch_timestamp,
                    guardian_sigs: sigs_vec,
                };
                FedStorage::write_swap_idempotency_in_wtx(
                    wtx,
                    &req.request_id,
                    req.in_tree_id,
                    &req.nullifiers[0],
                    &StoredSwapIdempotency {
                        request_hash: req_hash,
                        response: resp.clone(),
                    },
                )?;
                self.maybe_rotate_tree_in_wtx(wtx, state, &out_meta, false)?;
                Ok((
                    BftActionOutcome::SwapResponse(resp),
                    req.out_tree_id,
                    out_meta.leaf_count,
                    out_meta.current_root,
                ))
            }
            BftAction::CreateMeltQuote {
                quote_id,
                req,
                fee_reserve_grains,
                created_unix,
                expiry_unix,
            } => {
                let (addr_ver, addr_hash) =
                    parse_bech32m_for_network(&req.address, self.config.network)?;
                state.next_quote_seq = state.next_quote_seq.saturating_add(1);
                state.epoch_id += 1;
                let record = StoredMeltRecord {
                    quote_id: quote_id.clone(),
                    request_id: None,
                    recipient_address: req.address.clone(),
                    recipient_addr_version: addr_ver,
                    recipient_addr_hash: addr_hash,
                    payout_amount_grains: req.amount_grains,
                    fee_reserve_grains: *fee_reserve_grains,
                    speed: req.speed,
                    state: MeltState::Unpaid,
                    created_epoch_ts: *created_unix,
                    expiry_unix: *expiry_unix,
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
                    last_epoch_id: state.epoch_id,
                    last_epoch_timestamp: state.epoch_timestamp,
                    guardian_sigs: Vec::new(),
                };
                FedStorage::write_melt_in_wtx(wtx, &record)?;
                let (tid, lc, root) = active_snapshot(wtx, state.active_tree_id)?;
                Ok((
                    BftActionOutcome::MeltQuote(melt_record_to_quote(&record)),
                    tid,
                    lc,
                    root,
                ))
            }
            BftAction::Melt { req } => {
                let req_hash = hash_melt_request(req);
                if let Some(cached) = self.storage.load_melt_idempotency(
                    &req.request_id,
                    req.in_tree_id,
                    &req.nullifiers[0],
                )? {
                    if cached.request_hash == req_hash {
                        let rec = self.storage.load_melt(&cached.quote_id)?.ok_or_else(|| {
                            FedError::NotFound(format!("melt quote {}", cached.quote_id))
                        })?;
                        state.epoch_id += 1;
                        let (tid, lc, root) = active_snapshot(wtx, state.active_tree_id)?;
                        return Ok((
                            BftActionOutcome::MeltResponse(melt_record_to_response(
                                &rec,
                                &req.request_id,
                            )),
                            tid,
                            lc,
                            root,
                        ));
                    }
                }
                let mut quote = self
                    .storage
                    .load_melt(&req.quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt quote {}", req.quote_id)))?;
                FedStorage::ensure_nullifiers_unspent_in_wtx(wtx, req.in_tree_id, &req.nullifiers)?;
                FedStorage::lock_nullifiers_pending_in_wtx(
                    wtx,
                    req.in_tree_id,
                    &req.nullifiers,
                    &quote.quote_id,
                )?;
                state.epoch_id += 1;
                let refund_note_id = req.refund_note_id.unwrap_or([0u8; 32]);
                let refund_lock_hash = req.refund_lock_hash.unwrap_or(BEARER_LOCK_HASH);
                quote.request_id = Some(req.request_id.clone());
                // Deterministic across all replicas regardless of local L1 RPC UTXO view!
                quote.state = MeltState::Pending;
                quote.in_tree_id = Some(req.in_tree_id);
                quote.out_tree_id = Some(req.out_tree_id);
                quote.nullifiers = req.nullifiers.clone();
                quote.pending_out_commitments = req.out_commitments.clone();
                quote.pending_hints = req.recovery_hints.clone();
                quote.fee_grains = req.fee;
                quote.bind_digest = req.bind_digest;
                quote.refund_note_id = if refund_note_id != [0u8; 32] {
                    Some(refund_note_id)
                } else {
                    None
                };
                quote.refund_lock_hash = if refund_note_id != [0u8; 32] {
                    Some(refund_lock_hash)
                } else {
                    None
                };
                quote.refund_recovery_hint = if refund_note_id != [0u8; 32] {
                    req.refund_recovery_hint.clone()
                } else {
                    None
                };
                quote.last_epoch_id = state.epoch_id;
                quote.last_epoch_timestamp = state.epoch_timestamp;
                quote.guardian_sigs = sigs_vec;
                FedStorage::write_melt_in_wtx(wtx, &quote)?;
                FedStorage::write_melt_idempotency_in_wtx(
                    wtx,
                    &req.request_id,
                    req.in_tree_id,
                    &req.nullifiers[0],
                    &StoredMeltIdempotency {
                        request_hash: req_hash,
                        quote_id: quote.quote_id.clone(),
                    },
                )?;
                let (tid, lc, root) = active_snapshot(wtx, state.active_tree_id)?;
                Ok((
                    BftActionOutcome::MeltResponse(melt_record_to_response(
                        &quote,
                        &req.request_id,
                    )),
                    tid,
                    lc,
                    root,
                ))
            }
            BftAction::ProposeMeltBatch {
                batch_id,
                melt_quote_ids,
                inputs,
                outputs,
                fee_grains,
                change_amount_grains,
                change_out_index,
                unsigned_tx_bytes,
                l1_txid,
            } => {
                let mut input_derivation_indices = Vec::with_capacity(inputs.len());
                let mut descriptors_map: BTreeMap<Hash32, MultisigDescriptor> = BTreeMap::new();
                for inp in inputs {
                    let derived = guard
                        .vault_keys
                        .lookup_by_hash(&inp.utxo.output.addr_hash)
                        .ok_or_else(|| {
                            FedError::PolicyViolation("missing hot pool input descriptor".into())
                        })?;
                    input_derivation_indices.push(derived.index);
                    descriptors_map.insert(derived.addr_hash, derived.descriptor.clone());
                }
                let input_descriptors: Vec<MultisigDescriptor> =
                    descriptors_map.into_values().collect();

                let (change_descriptor, change_derivation_index) = match change_out_index {
                    Some(idx) => {
                        let out = outputs.get(*idx as usize).ok_or_else(|| {
                            FedError::InvalidRequest("bad change_out_index".into())
                        })?;
                        let derived =
                            guard
                                .vault_keys
                                .lookup_by_hash(&out.addr_hash)
                                .ok_or_else(|| {
                                    FedError::PolicyViolation(
                                        "missing hot change descriptor".into(),
                                    )
                                })?;
                        (derived.descriptor.clone(), derived.index)
                    }
                    None => {
                        let fallback = guard
                            .vault_keys
                            .derive_address(VaultTier::HotPayoutPool, 0)?;
                        (fallback.descriptor, 0)
                    }
                };

                state.epoch_id += 1;
                state.next_batch_seq = state.next_batch_seq.saturating_add(1);

                let mut total_payout = 0u64;
                for qid in melt_quote_ids {
                    let mut m = self
                        .storage
                        .load_melt(qid)?
                        .ok_or_else(|| FedError::NotFound(format!("melt quote {qid}")))?;
                    total_payout = total_payout.saturating_add(m.payout_amount_grains);
                    m.batch_id = Some(batch_id.clone());
                    m.l1_txid = Some(*l1_txid);
                    FedStorage::write_melt_in_wtx(wtx, &m)?;
                }
                guard
                    .hot_signer
                    .record_approved_outflow(state.epoch_timestamp, total_payout);

                let stored_batch = StoredMeltBatch {
                    batch_id: batch_id.clone(),
                    quote_ids: melt_quote_ids.clone(),
                    state: MeltBatchState::Broadcasting,
                    l1_txid: *l1_txid,
                    raw_tx_bytes: unsigned_tx_bytes.clone(),
                    spent_inputs: inputs.clone(),
                    input_derivation_indices,
                    input_descriptors,
                    change_descriptor,
                    change_derivation_index,
                    change_amount_grains: *change_amount_grains,
                    change_out_index: *change_out_index,
                    fee_grains: *fee_grains,
                    rbf_count: 0,
                    broadcast_epoch_ts: state.epoch_timestamp,
                    last_retry_epoch_ts: state.epoch_timestamp,
                    pending_rbf_txid: None,
                    pending_rbf_raw_tx_bytes: None,
                    pending_rbf_fee_grains: None,
                    pending_rbf_change_amount_grains: None,
                    pending_rbf_change_out_index: None,
                    invalidation_txid: None,
                    invalidation_raw_tx_bytes: None,
                    invalidation_reserved_outpoints: Vec::new(),
                };
                FedStorage::write_melt_batch_in_wtx(wtx, &stored_batch)?;

                // Reserve matching inputs in local VAULT_UTXOS_TABLE if present.
                let input_ops: BTreeSet<OutPoint> = inputs.iter().map(|i| i.outpoint).collect();
                for mut rec in self.storage.list_vault_utxos()? {
                    if input_ops.contains(&rec.outpoint) {
                        rec.reserved_by_batch = Some(batch_id.clone());
                        FedStorage::write_vault_utxo_in_wtx(wtx, &rec)?;
                    }
                }

                let (tid, lc, root) = active_snapshot(wtx, state.active_tree_id)?;
                Ok((
                    BftActionOutcome::MeltBatchProposed {
                        batch_id: batch_id.clone(),
                        l1_txid: *l1_txid,
                    },
                    tid,
                    lc,
                    root,
                ))
            }
            BftAction::MarkMeltBroadcast { batch_id, l1_txid } => {
                let mut batch = self
                    .storage
                    .load_melt_batch(batch_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
                state.epoch_id += 1;
                batch.state = MeltBatchState::Broadcast;
                FedStorage::write_melt_batch_in_wtx(wtx, &batch)?;
                for qid in &batch.quote_ids {
                    if let Some(mut m) = self.storage.load_melt(qid)? {
                        m.state = MeltState::Broadcast;
                        m.l1_txid = Some(*l1_txid);
                        FedStorage::write_melt_in_wtx(wtx, &m)?;
                    }
                }
                let (tid, lc, root) = active_snapshot(wtx, state.active_tree_id)?;
                Ok((BftActionOutcome::Applied, tid, lc, root))
            }
            BftAction::ConfirmMeltBatch {
                batch_id,
                confirmations,
                ..
            } => {
                let mut batch = self
                    .storage
                    .load_melt_batch(batch_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
                let last_tree_snap = self.apply_confirmed_batch_in_wtx(
                    wtx,
                    state,
                    &mut batch,
                    *confirmations,
                    Some(&sigs_vec),
                )?;
                let (tid, lc, root) = match last_tree_snap {
                    Some(s) => s,
                    None => active_snapshot(wtx, state.active_tree_id)?,
                };
                Ok((BftActionOutcome::Applied, tid, lc, root))
            }
            BftAction::ProposeAntiZombieSweep {
                batch_id,
                invalidation_txid,
                inputs,
                unsigned_tx_bytes,
                ..
            } => {
                let mut batch = self
                    .storage
                    .load_melt_batch(batch_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
                state.epoch_id += 1;

                let first_batch_op = batch.spent_inputs.first().map(|i| i.outpoint);
                // C4: Reserve all additional inputs by filtering out `batch.spent_inputs[0]`
                // (never `.skip(1)` because inputs are canonically sorted by OutPoint!).
                let extra_ops: BTreeSet<OutPoint> = inputs
                    .iter()
                    .filter(|i| Some(i.outpoint) != first_batch_op)
                    .map(|i| i.outpoint)
                    .collect();
                batch.state = MeltBatchState::Invalidating;
                batch.invalidation_txid = Some(*invalidation_txid);
                batch.invalidation_raw_tx_bytes = Some(unsigned_tx_bytes.clone());
                batch.invalidation_reserved_outpoints = extra_ops.iter().copied().collect();
                FedStorage::write_melt_batch_in_wtx(wtx, &batch)?;

                if !extra_ops.is_empty() {
                    for mut rec in self.storage.list_vault_utxos()? {
                        if extra_ops.contains(&rec.outpoint) {
                            rec.reserved_by_batch = Some(batch.batch_id.clone());
                            FedStorage::write_vault_utxo_in_wtx(wtx, &rec)?;
                        }
                    }
                }
                let (tid, lc, root) = active_snapshot(wtx, state.active_tree_id)?;
                Ok((
                    BftActionOutcome::AntiZombieSweepProposed {
                        batch_id: batch_id.clone(),
                        invalidation_txid: *invalidation_txid,
                    },
                    tid,
                    lc,
                    root,
                ))
            }
            BftAction::RefundMeltBatch {
                batch_id,
                invalidation_txid,
                ..
            } => {
                let mut batch = self
                    .storage
                    .load_melt_batch(batch_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
                batch.invalidation_txid = Some(*invalidation_txid);
                let last_tree_snap =
                    self.apply_refunded_batch_in_wtx(wtx, state, &mut batch, Some(&sigs_vec))?;
                let (tid, lc, root) = match last_tree_snap {
                    Some(s) => s,
                    None => active_snapshot(wtx, state.active_tree_id)?,
                };
                Ok((BftActionOutcome::Applied, tid, lc, root))
            }
            BftAction::AdvanceClock {
                epoch_timestamp, ..
            } => {
                state.epoch_id += 1;
                state.epoch_timestamp = *epoch_timestamp;
                guard.clock.epoch_timestamp = *epoch_timestamp;
                // Deterministically transition past-expiry unpaid mint & melt quotes to `Expired`
                // on every BFT replica (mint quotes remain monitored until `monitor_until_unix`).
                FedStorage::expire_unpaid_deposits_in_wtx(wtx, *epoch_timestamp)?;
                FedStorage::expire_unpaid_melts_in_wtx(wtx, *epoch_timestamp)?;
                let (tid, lc, root) = active_snapshot(wtx, state.active_tree_id)?;
                Ok((
                    BftActionOutcome::ClockAdvanced {
                        epoch_timestamp: *epoch_timestamp,
                    },
                    tid,
                    lc,
                    root,
                ))
            }
            BftAction::RotateTree { force, gov_cert } => {
                if *force {
                    if let Some(cert) = gov_cert {
                        FedStorage::mark_gov_cert_used_in_wtx(
                            wtx,
                            &cert.digest(),
                            committed_epoch_seq,
                        )?;
                    }
                }
                state.epoch_id += 1;
                let meta = FedStorage::load_tree_meta_in_wtx(wtx, state.active_tree_id)?
                    .ok_or_else(|| FedError::Storage("missing active tree meta".into()))?;
                let rotated = self.maybe_rotate_tree_in_wtx(wtx, state, &meta, *force)?;
                let (tid, lc, root) = active_snapshot(wtx, state.active_tree_id)?;
                Ok((
                    BftActionOutcome::TreeRotated {
                        new_active_tree_id: rotated,
                    },
                    tid,
                    lc,
                    root,
                ))
            }
            BftAction::PruneTree { tree_id, gov_cert } => {
                FedStorage::mark_gov_cert_used_in_wtx(
                    wtx,
                    &gov_cert.digest(),
                    committed_epoch_seq,
                )?;
                let mut meta = FedStorage::load_tree_meta_in_wtx(wtx, *tree_id)?
                    .ok_or_else(|| FedError::NotFound(format!("merkle tree {tree_id}")))?;
                if FedStorage::has_inflight_melts_targeting_tree_in_wtx(wtx, *tree_id)? {
                    return Err(FedError::Conflict(format!(
                        "tree {tree_id} still has in-flight melts targeting it"
                    )));
                }
                let final_root = meta.final_root.unwrap_or(meta.current_root);
                let (pruned_nodes, pruned_nfs, pruned_hints, nf_digest) =
                    FedStorage::prune_tree_partitions_in_wtx(wtx, *tree_id)?;
                meta.state = TreeState::Pruned;
                meta.rolling_roots.clear();
                state.epoch_id += 1;
                FedStorage::write_tree_meta(wtx, &meta)?;
                let snap = PrunedTreeSnapshot {
                    tree_id: *tree_id,
                    final_root,
                    leaf_count: meta.leaf_count,
                    pruned_merkle_nodes: pruned_nodes,
                    pruned_spent_nullifiers: pruned_nfs,
                    pruned_recovery_hints: pruned_hints,
                    spent_nullifiers_digest: nf_digest,
                    pruned_at_epoch: state.epoch_id,
                    guardian_sigs: sigs_vec,
                };
                Ok((
                    BftActionOutcome::TreePruned(snap),
                    *tree_id,
                    meta.leaf_count,
                    final_root,
                ))
            }
            BftAction::EnterMigrating {
                target_fed_id,
                deadline_unix,
                gov_cert,
            } => {
                FedStorage::mark_gov_cert_used_in_wtx(
                    wtx,
                    &gov_cert.digest(),
                    committed_epoch_seq,
                )?;
                state.epoch_id += 1;
                state.status = FederationStatus::Migrating;
                state.migration_target_fed_id = Some(*target_fed_id);
                state.migration_deadline_unix = Some(*deadline_unix);
                let (tid, lc, root) = active_snapshot(wtx, state.active_tree_id)?;
                Ok((BftActionOutcome::Applied, tid, lc, root))
            }
            BftAction::ResetCircuitBreaker { gov_cert } => {
                FedStorage::mark_gov_cert_used_in_wtx(
                    wtx,
                    &gov_cert.digest(),
                    committed_epoch_seq,
                )?;
                state.epoch_id += 1;
                guard.hot_signer.reset_circuit_breaker();
                let (tid, lc, root) = active_snapshot(wtx, state.active_tree_id)?;
                Ok((BftActionOutcome::Applied, tid, lc, root))
            }
            BftAction::ResetFastConfs { gov_cert } => {
                FedStorage::mark_gov_cert_used_in_wtx(
                    wtx,
                    &gov_cert.digest(),
                    committed_epoch_seq,
                )?;
                state.epoch_id += 1;
                state.fast_confirmations_paused = false;
                let (tid, lc, root) = active_snapshot(wtx, state.active_tree_id)?;
                Ok((BftActionOutcome::Applied, tid, lc, root))
            }
        }
    }

    /// Patch `guardian_sigs` on persisted responses ONLY when their committed `epoch_id` matches
    /// `expected_epoch_id` (H4: never corrupt older idempotently-cached responses' attestations!).
    fn patch_persisted_action_sigs_in_wtx(
        &self,
        wtx: &redb::WriteTransaction,
        action: &BftAction,
        expected_epoch_id: u64,
        sigs: &[GuardianSignature],
    ) -> FedResult<()> {
        match action {
            BftAction::Mint { req } => {
                if let Some(mut q) = FedStorage::load_deposit_in_wtx(wtx, &req.quote_id)? {
                    if let Some(ref mut resp) = q.issued_response {
                        if resp.epoch_id == expected_epoch_id {
                            resp.guardian_sigs = sigs.to_vec();
                            FedStorage::write_deposit_in_wtx(wtx, &q)?;
                        }
                    }
                }
            }
            BftAction::Swap { req } => {
                if let Some(mut cached) = FedStorage::load_swap_idempotency_in_wtx(
                    wtx,
                    &req.request_id,
                    req.in_tree_id,
                    &req.nullifiers[0],
                )? {
                    if cached.response.epoch_id == expected_epoch_id {
                        cached.response.guardian_sigs = sigs.to_vec();
                        FedStorage::write_swap_idempotency_in_wtx(
                            wtx,
                            &req.request_id,
                            req.in_tree_id,
                            &req.nullifiers[0],
                            &cached,
                        )?;
                    }
                }
            }
            BftAction::Melt { req } => {
                if let Some(mut m) = FedStorage::load_melt_in_wtx(wtx, &req.quote_id)? {
                    if m.last_epoch_id == expected_epoch_id {
                        m.guardian_sigs = sigs.to_vec();
                        FedStorage::write_melt_in_wtx(wtx, &m)?;
                    }
                }
            }
            BftAction::ConfirmMeltBatch { batch_id, .. }
            | BftAction::RefundMeltBatch { batch_id, .. } => {
                if let Some(batch) = FedStorage::load_melt_batch_in_wtx(wtx, batch_id)? {
                    for qid in &batch.quote_ids {
                        if let Some(mut m) = FedStorage::load_melt_in_wtx(wtx, qid)? {
                            if m.last_epoch_id == expected_epoch_id {
                                m.guardian_sigs = sigs.to_vec();
                                FedStorage::write_melt_in_wtx(wtx, &m)?;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    fn maybe_rotate_tree_in_wtx(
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

    /// Shared atomic confirmation transition used by BOTH v0.1 `finalize_confirmed_batch` and
    /// v0.2 `BftAction::ConfirmMeltBatch`. When `provided_sigs` is `None`, signs per-melt epoch
    /// attestations via `self.quorum.attest_epoch`.
    fn apply_confirmed_batch_in_wtx(
        &self,
        wtx: &redb::WriteTransaction,
        state: &mut StoredFederationState,
        batch: &mut StoredMeltBatch,
        confirmations: u64,
        provided_sigs: Option<&[GuardianSignature]>,
    ) -> FedResult<Option<(u32, u32, Hash32)>> {
        state.epoch_id += 1;

        let mut total_fee_reserves = 0u64;
        let mut last_tree_snap: Option<(u32, u32, Hash32)> = None;
        for qid in &batch.quote_ids {
            let Some(mut m) = self.storage.load_melt(qid)? else {
                continue;
            };
            let in_tree_id = m.in_tree_id.unwrap_or(0);
            FedStorage::unlock_pending_nullifiers_in_wtx(wtx, in_tree_id, &m.nullifiers)?;
            FedStorage::mark_nullifiers_spent_in_wtx(
                wtx,
                in_tree_id,
                &m.nullifiers,
                state.epoch_id,
            )?;

            // Append held change commitments ONLY NOW that L1 reached standard_confirmations!
            // Tree rotation is deferred while melts target `out_tree_id`, so `target_tree` is guaranteed ACTIVE.
            let target_tree = m.out_tree_id.unwrap_or(state.active_tree_id);

            let (change_indices, tree_meta) = if m.pending_out_commitments.is_empty() {
                let tm = FedStorage::load_tree_meta_in_wtx(wtx, target_tree)?
                    .ok_or_else(|| FedError::Storage("missing active tree".into()))?;
                (Vec::new(), tm)
            } else {
                FedStorage::append_commitments_in_wtx(wtx, target_tree, &m.pending_out_commitments)?
            };

            if !m.pending_hints.is_empty() && !change_indices.is_empty() {
                let pairs: Vec<(u32, _)> = change_indices
                    .iter()
                    .zip(m.pending_hints.iter())
                    .map(|(&idx, h)| (idx, h.clone()))
                    .collect();
                FedStorage::write_recovery_hints_in_wtx(wtx, target_tree, &pairs)?;
            }

            let burned = m.payout_amount_grains.saturating_add(m.fee_reserve_grains);
            state.total_confirmed_melted_grains =
                state.total_confirmed_melted_grains.saturating_add(burned);
            state.total_swap_fees_grains =
                state.total_swap_fees_grains.saturating_add(m.fee_grains);
            total_fee_reserves = total_fee_reserves.saturating_add(m.fee_reserve_grains);

            let sigs = match provided_sigs {
                Some(s) => s.to_vec(),
                None => {
                    let att = EpochAttestation {
                        federation_id: self.federation_id,
                        epoch_id: state.epoch_id,
                        epoch_timestamp: state.epoch_timestamp,
                        tree_id: target_tree,
                        leaf_count: tree_meta.leaf_count,
                        anchor_root: tree_meta.current_root,
                    };
                    self.quorum.attest_epoch(&att)?
                }
            };

            m.state = MeltState::Confirmed;
            m.l1_txid = Some(batch.l1_txid);
            m.confirmations = confirmations;
            m.change_leaf_indices = change_indices;
            m.last_epoch_id = state.epoch_id;
            m.last_epoch_timestamp = state.epoch_timestamp;
            m.guardian_sigs = sigs;
            FedStorage::write_melt_in_wtx(wtx, &m)?;
            last_tree_snap = Some((target_tree, tree_meta.leaf_count, tree_meta.current_root));
        }

        // Unused melt fee reserve (fee_reserves - actual L1 miner fee) accrues to fee_reserve_grains.
        let surplus_fee = total_fee_reserves.saturating_sub(batch.fee_grains);
        state.fee_reserve_grains = state.fee_reserve_grains.saturating_add(surplus_fee);

        batch.state = MeltBatchState::Confirmed;
        FedStorage::write_melt_batch_in_wtx(wtx, batch)?;
        FedStorage::release_batch_utxo_reservations_in_wtx(wtx, &batch.batch_id)?;
        if let Some(active_meta) = FedStorage::load_tree_meta_in_wtx(wtx, state.active_tree_id)? {
            self.maybe_rotate_tree_in_wtx(wtx, state, &active_meta, false)?;
        }
        Ok(last_tree_snap)
    }

    fn finalize_confirmed_batch(
        &self,
        state: &mut StoredFederationState,
        batch: &mut StoredMeltBatch,
        confirmations: u64,
    ) -> FedResult<()> {
        let wtx = self.storage.begin_write()?;
        self.apply_confirmed_batch_in_wtx(&wtx, state, batch, confirmations, None)?;
        FedStorage::write_fed_state(&wtx, state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    fn update_batch_confirmations(
        &self,
        batch: &StoredMeltBatch,
        confirmations: u64,
    ) -> FedResult<()> {
        let wtx = self.storage.begin_write()?;
        for qid in &batch.quote_ids {
            if let Some(mut m) = self.storage.load_melt(qid)? {
                m.l1_txid = Some(batch.l1_txid);
                m.confirmations = confirmations;
                m.rbf_count = batch.rbf_count;
                FedStorage::write_melt_in_wtx(&wtx, &m)?;
            }
        }
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    fn try_rbf_bump_batch(
        &self,
        guard: &mut EngineMutable,
        batch: &mut StoredMeltBatch,
        now_unix: u64,
    ) -> FedResult<()> {
        let old_tx = batch.decode_tx()?;
        let additional_fee = self.config.rbf_fee_step_grains;
        let new_cum_fee = batch.fee_grains.saturating_add(additional_fee);

        let EngineMutable {
            ref vault_keys,
            ref mut hot_signer,
            ..
        } = *guard;

        let bump = hot_signer.authorize_and_sign_rbf_bump(
            &old_tx,
            &batch.spent_inputs,
            &batch.input_descriptors,
            &batch.input_derivation_indices,
            &batch.change_descriptor,
            batch.change_derivation_index,
            new_cum_fee,
            additional_fee,
            vault_keys,
        )?;

        let new_txid = bump.tx.txid();
        let new_raw = bump.tx.to_bytes();
        // M11: inspect actual outputs so dropped dust change sets change_amount=0 & change_out_index=None.
        let (new_change_amount, new_change_out_index) =
            match find_change_output(&bump.tx, &batch.change_descriptor) {
                Some((idx, amt)) => (amt, Some(idx as u32)),
                None => (0, None),
            };
        let total_in: u64 = batch
            .spent_inputs
            .iter()
            .try_fold(0u64, |acc, i| acc.checked_add(i.utxo.output.amount))
            .ok_or_else(|| FedError::InvalidRequest("RBF input sum overflow".into()))?;
        let total_out: u64 = bump
            .tx
            .outputs
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.amount))
            .ok_or_else(|| FedError::InvalidRequest("RBF output sum overflow".into()))?;
        let computed_fee = total_in.saturating_sub(total_out);

        // C5 WAL Persist-Before-Broadcast: record pending RBF replacement BEFORE calling `bump_tx`!
        batch.pending_rbf_txid = Some(new_txid);
        batch.pending_rbf_raw_tx_bytes = Some(new_raw.clone());
        batch.pending_rbf_fee_grains = Some(computed_fee);
        batch.pending_rbf_change_amount_grains = Some(new_change_amount);
        batch.pending_rbf_change_out_index = new_change_out_index;
        {
            let wtx = self.storage.begin_write()?;
            FedStorage::write_melt_batch_in_wtx(&wtx, batch)?;
            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        }

        let res = match self.rpc.bump_tx(&bump) {
            Ok(r) => r,
            Err(e) => {
                // Leave pending_rbf_* intact only if ambiguous; since bump_tx returned an RPC error
                // immediately, tick_l1_sync will still verify via get_tx on next tick or clean up.
                return Err(e);
            }
        };

        batch.l1_txid = new_txid;
        batch.raw_tx_bytes = new_raw;
        batch.fee_grains = res.fee;
        batch.change_amount_grains = new_change_amount;
        batch.change_out_index = new_change_out_index;
        batch.rbf_count += 1;
        batch.last_retry_epoch_ts = now_unix;
        batch.pending_rbf_txid = None;
        batch.pending_rbf_raw_tx_bytes = None;
        batch.pending_rbf_fee_grains = None;
        batch.pending_rbf_change_amount_grains = None;
        batch.pending_rbf_change_out_index = None;

        let wtx = self.storage.begin_write()?;
        FedStorage::write_melt_batch_in_wtx(&wtx, batch)?;
        for qid in &batch.quote_ids {
            if let Some(mut m) = self.storage.load_melt(qid)? {
                m.l1_txid = Some(new_txid);
                m.rbf_count = batch.rbf_count;
                FedStorage::write_melt_in_wtx(&wtx, &m)?;
            }
        }
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Mandatory Anti-Zombie Invalidation (SIP-0002 §6.4):
    /// Spends `batch.spent_inputs[0]` (plus additional available Hot Pool UTXOs if the first
    /// input alone is smaller than `sweep_fee + DUST_FLOOR`) back to a fresh Hot Pool `xsl2:`
    /// address, committing WAL state BEFORE broadcasting `submit_tx` (C5).
    fn initiate_anti_zombie_invalidation(
        &self,
        guard: &mut EngineMutable,
        state: &mut StoredFederationState,
        batch: &mut StoredMeltBatch,
        currently_in_mempool: bool,
    ) -> FedResult<()> {
        let first_inp = batch
            .spent_inputs
            .first()
            .ok_or_else(|| FedError::Storage("melt batch has no spent_inputs".into()))?;
        let first_idx = *batch.input_derivation_indices.first().unwrap_or(&0);
        let abandoned_rec = VaultUtxoRecord {
            tier: VaultTier::HotPayoutPool,
            derivation_index: first_idx,
            outpoint: first_inp.outpoint,
            utxo: first_inp.utxo.clone(),
            mature: true,
            reserved_by_batch: Some(batch.batch_id.clone()),
        };

        let mut sweep_inputs = vec![abandoned_rec];
        let mut sweep_sum = first_inp.utxo.output.amount;
        let mut extra_reserved: Vec<VaultUtxoRecord> = Vec::new();
        let mut est_fee = crate::vault::estimate_multisig_tx_fee(
            sweep_inputs.len(),
            1,
            self.config.threshold,
            self.config.guardians.len() as u8,
            &self.config.hot_signer_policy,
        )
        .max(self.config.hot_signer_policy.min_tx_fee_grains);

        if sweep_sum < est_fee.saturating_add(DUST_FLOOR) {
            let mut extras: Vec<VaultUtxoRecord> = self
                .storage
                .list_vault_utxos()?
                .into_iter()
                .filter(|u| {
                    u.tier == VaultTier::HotPayoutPool
                        && u.mature
                        && u.reserved_by_batch.is_none()
                        && u.outpoint != first_inp.outpoint
                })
                .collect();
            extras.sort_by_key(|u| u.outpoint);
            for mut u in extras {
                u.reserved_by_batch = Some(batch.batch_id.clone());
                sweep_sum = sweep_sum.saturating_add(u.utxo.output.amount);
                sweep_inputs.push(u.clone());
                extra_reserved.push(u);
                est_fee = crate::vault::estimate_multisig_tx_fee(
                    sweep_inputs.len(),
                    1,
                    self.config.threshold,
                    self.config.guardians.len() as u8,
                    &self.config.hot_signer_policy,
                )
                .max(self.config.hot_signer_policy.min_tx_fee_grains);
                if sweep_sum >= est_fee.saturating_add(DUST_FLOOR) {
                    break;
                }
            }
        }

        // C2 + H1: Always sweep back to reserved Hot Payout Pool index 0.
        let sweep_dest = guard
            .vault_keys
            .derive_address(VaultTier::HotPayoutPool, 0)?;

        let EngineMutable {
            ref vault_keys,
            ref mut hot_signer,
            ..
        } = *guard;
        let sweep_tx = hot_signer.authorize_and_sign_anti_zombie_sweep_multi(
            &sweep_inputs,
            &sweep_dest,
            vault_keys,
        )?;
        let inv_txid = sweep_tx.txid();

        // C5 WAL Persist-Before-Broadcast: commit `Invalidating` + raw tx + extra UTXO reservations
        // to `redb` BEFORE calling `self.rpc.submit_tx`!
        batch.state = MeltBatchState::Invalidating;
        batch.invalidation_txid = Some(inv_txid);
        batch.invalidation_raw_tx_bytes = Some(sweep_tx.to_bytes());
        batch.invalidation_reserved_outpoints = extra_reserved.iter().map(|u| u.outpoint).collect();

        let wtx = self.storage.begin_write()?;
        FedStorage::write_melt_batch_in_wtx(&wtx, batch)?;
        for u in &extra_reserved {
            FedStorage::write_vault_utxo_in_wtx(&wtx, u)?;
        }
        FedStorage::write_fed_state(&wtx, state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        // Now broadcast anti-zombie self-spend. (If original tx is still in mempool and conflicts,
        // or RPC fails transiently, `Invalidating` is already durably persisted and `tick_l1_sync`
        // will reconcile/re-broadcast automatically!)
        if let Err(e) = self.rpc.submit_tx(&sweep_tx, true) {
            if !currently_in_mempool {
                return Err(e);
            }
        }
        Ok(())
    }

    /// Shared atomic Path-A / Path-B refund transition used by BOTH v0.1 `finalize_refunded_batch`
    /// and v0.2 `BftAction::RefundMeltBatch` (invoked ONLY AFTER anti-zombie invalidation sweep
    /// reaches `>= standard_confirmations`).
    fn apply_refunded_batch_in_wtx(
        &self,
        wtx: &redb::WriteTransaction,
        state: &mut StoredFederationState,
        batch: &mut StoredMeltBatch,
        provided_sigs: Option<&[GuardianSignature]>,
    ) -> FedResult<Option<(u32, u32, Hash32)>> {
        state.epoch_id += 1;

        let mut last_tree_snap: Option<(u32, u32, Hash32)> = None;
        for qid in &batch.quote_ids {
            let Some(mut m) = self.storage.load_melt(qid)? else {
                continue;
            };
            let in_tree_id = m.in_tree_id.unwrap_or(0);

            if let Some(refund_note_id) = m.refund_note_id {
                // Path B: BFT Refund-Note Mint (nullifiers PENDING -> SPENT; mint refund note of
                // `melt_amount` to `(refund_note_id, refund_lock_hash)` + append held change).
                FedStorage::unlock_pending_nullifiers_in_wtx(wtx, in_tree_id, &m.nullifiers)?;
                FedStorage::mark_nullifiers_spent_in_wtx(
                    wtx,
                    in_tree_id,
                    &m.nullifiers,
                    state.epoch_id,
                )?;
                let target_tree = m.out_tree_id.unwrap_or(state.active_tree_id);
                let melt_amount = m.payout_amount_grains.saturating_add(m.fee_reserve_grains);
                let refund_lock = m.refund_lock_hash.unwrap_or(BEARER_LOCK_HASH);
                let cm_refund = compute_commitment(
                    &self.federation_id,
                    target_tree,
                    melt_amount,
                    &refund_lock,
                    &refund_note_id,
                )?;
                let mut to_append = Vec::with_capacity(1 + m.pending_out_commitments.len());
                to_append.push(cm_refund);
                to_append.extend_from_slice(&m.pending_out_commitments);

                let (indices, tree_meta) =
                    FedStorage::append_commitments_in_wtx(wtx, target_tree, &to_append)?;
                let refund_idx = indices[0];
                let change_indices = indices[1..].to_vec();

                let mut hint_pairs = Vec::new();
                if let Some(refund_hint) = &m.refund_recovery_hint {
                    hint_pairs.push((refund_idx, refund_hint.clone()));
                }
                if !m.pending_hints.is_empty() && !change_indices.is_empty() {
                    hint_pairs.extend(
                        change_indices
                            .iter()
                            .zip(m.pending_hints.iter())
                            .map(|(&idx, h)| (idx, h.clone())),
                    );
                }
                if !hint_pairs.is_empty() {
                    FedStorage::write_recovery_hints_in_wtx(wtx, target_tree, &hint_pairs)?;
                }

                let sigs = match provided_sigs {
                    Some(s) => s.to_vec(),
                    None => {
                        let att = EpochAttestation {
                            federation_id: self.federation_id,
                            epoch_id: state.epoch_id,
                            epoch_timestamp: state.epoch_timestamp,
                            tree_id: target_tree,
                            leaf_count: tree_meta.leaf_count,
                            anchor_root: tree_meta.current_root,
                        };
                        self.quorum.attest_epoch(&att)?
                    }
                };
                m.state = MeltState::Refunded;
                m.refund_leaf_index = Some(refund_idx);
                m.change_leaf_indices = change_indices;
                m.last_epoch_id = state.epoch_id;
                m.last_epoch_timestamp = state.epoch_timestamp;
                m.guardian_sigs = sigs;
                last_tree_snap = Some((target_tree, tree_meta.leaf_count, tree_meta.current_root));
            } else {
                // Path A (Default): Clean Un-spend! Release nullifiers PENDING -> UNSPENT,
                // clear the secondary `(in_tree_id, nullifiers[0])` melt idempotency key so the
                // recovered note can be melted again under a fresh `request_id` (while retaining
                // `req:<old_request_id>` so retries of the old request still return `Refunded`),
                // and discard held change commitments (restores 100% even if change == 0).
                FedStorage::unlock_pending_nullifiers_in_wtx(wtx, in_tree_id, &m.nullifiers)?;
                if let Some(nf0) = m.nullifiers.first() {
                    FedStorage::remove_melt_nullifier_idempotency_in_wtx(wtx, in_tree_id, nf0)?;
                }
                let sigs = match provided_sigs {
                    Some(s) => s.to_vec(),
                    None => {
                        let active_meta =
                            FedStorage::load_tree_meta_in_wtx(wtx, state.active_tree_id)?
                                .ok_or_else(|| FedError::Storage("missing active tree".into()))?;
                        let att = EpochAttestation {
                            federation_id: self.federation_id,
                            epoch_id: state.epoch_id,
                            epoch_timestamp: state.epoch_timestamp,
                            tree_id: state.active_tree_id,
                            leaf_count: active_meta.leaf_count,
                            anchor_root: active_meta.current_root,
                        };
                        self.quorum.attest_epoch(&att)?
                    }
                };
                m.state = MeltState::Refunded;
                m.refund_leaf_index = None;
                m.change_leaf_indices.clear();
                m.last_epoch_id = state.epoch_id;
                m.last_epoch_timestamp = state.epoch_timestamp;
                m.guardian_sigs = sigs;
            }
            FedStorage::write_melt_in_wtx(wtx, &m)?;
        }

        batch.state = MeltBatchState::Refunded;
        FedStorage::write_melt_batch_in_wtx(wtx, batch)?;
        FedStorage::release_batch_utxo_reservations_in_wtx(wtx, &batch.batch_id)?;
        if let Some(active_meta) = FedStorage::load_tree_meta_in_wtx(wtx, state.active_tree_id)? {
            self.maybe_rotate_tree_in_wtx(wtx, state, &active_meta, false)?;
        }
        Ok(last_tree_snap)
    }

    /// Finalize timed-out melts to `REFUNDED` ONLY AFTER anti-zombie invalidation sweep reaches
    /// `>= standard_confirmations` (zero lost funds even when `change == 0`!).
    fn finalize_refunded_batch(
        &self,
        state: &mut StoredFederationState,
        batch: &mut StoredMeltBatch,
    ) -> FedResult<()> {
        let wtx = self.storage.begin_write()?;
        self.apply_refunded_batch_in_wtx(&wtx, state, batch, None)?;
        FedStorage::write_fed_state(&wtx, state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    fn maybe_sweep_hot_surplus(
        &self,
        guard: &mut EngineMutable,
        state: &mut StoredFederationState,
        avail_hot_utxos: &[VaultUtxoRecord],
        confirmed_hot_grains: u64,
    ) -> FedResult<Option<Hash32>> {
        let cap = self.config.hot_signer_policy.hot_pool_cap_grains;
        if confirmed_hot_grains <= cap {
            return Ok(None);
        }
        let surplus = confirmed_hot_grains - cap;
        if surplus < DUST_FLOOR || avail_hot_utxos.is_empty() {
            return Ok(None);
        }
        // C2 + H1: Always sweep surplus to reserved Cold index 0 and change to reserved Hot index 0.
        let Ok(cold_dest) = guard.vault_keys.derive_address(VaultTier::ColdReserve, 0) else {
            return Ok(None);
        };
        let hot_change = guard
            .vault_keys
            .derive_address(VaultTier::HotPayoutPool, 0)?;

        let tx = guard.hot_signer.build_hot_surplus_sweep(
            avail_hot_utxos,
            &cold_dest,
            &hot_change,
            surplus,
            &guard.vault_keys,
        )?;
        let txid = tx.txid();
        let total_in: u64 = avail_hot_utxos
            .iter()
            .try_fold(0u64, |acc, u| acc.checked_add(u.utxo.output.amount))
            .ok_or_else(|| FedError::InvalidRequest("surplus sweep input sum overflow".into()))?;
        let total_out: u64 = tx
            .outputs
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.amount))
            .ok_or_else(|| FedError::InvalidRequest("surplus sweep output sum overflow".into()))?;
        let fee_grains = total_in.saturating_sub(total_out);

        // H7 + C5 WAL: reserve selected Hot Pool UTXOs and persist `Broadcasting` BEFORE `submit_tx`!
        let seq = state.next_batch_seq;
        state.next_batch_seq += 1;
        let transfer_id = format!("vt_sweep_{seq:016x}");
        let mut transfer = StoredVaultTransfer {
            transfer_id: transfer_id.clone(),
            kind: VaultTransferKind::HotToColdSurplusSweep,
            state: VaultTransferState::Broadcasting,
            l1_txid: Some(txid),
            raw_tx_bytes: Some(tx.to_bytes()),
            reserved_outpoints: avail_hot_utxos.iter().map(|u| u.outpoint).collect(),
            amount_grains: surplus,
            fee_grains,
            created_epoch_ts: state.epoch_timestamp,
            expiry_epoch_ts: state.epoch_timestamp.saturating_add(86_400),
        };
        {
            let wtx = self.storage.begin_write()?;
            FedStorage::write_vault_transfer_in_wtx(&wtx, &transfer)?;
            for u in avail_hot_utxos {
                let mut rec = u.clone();
                rec.reserved_by_batch = Some(transfer_id.clone());
                FedStorage::write_vault_utxo_in_wtx(&wtx, &rec)?;
            }
            FedStorage::write_fed_state(&wtx, state)?;
            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        }

        self.rpc.submit_tx(&tx, false)?;
        transfer.state = VaultTransferState::Broadcast;
        let wtx2 = self.storage.begin_write()?;
        FedStorage::write_vault_transfer_in_wtx(&wtx2, &transfer)?;
        wtx2.commit()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(Some(txid))
    }
}

/// Find the index and amount of the Hot Pool change output matching `change_descriptor` inside `tx`.
fn find_change_output(
    tx: &Transaction,
    change_descriptor: &crate::l1_tx::MultisigDescriptor,
) -> Option<(usize, u64)> {
    let change_hash = change_descriptor.addr_hash().ok()?;
    tx.outputs.iter().enumerate().find_map(|(idx, out)| {
        if out.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 && out.addr_hash == change_hash {
            Some((idx, out.amount))
        } else {
            None
        }
    })
}

fn melt_record_to_quote(rec: &StoredMeltRecord) -> MeltQuote {
    MeltQuote {
        quote_id: rec.quote_id.clone(),
        address: rec.recipient_address.clone(),
        amount_grains: rec.payout_amount_grains,
        fee_reserve_grains: rec.fee_reserve_grains,
        speed: rec.speed,
        state: rec.state,
        expiry_unix: rec.expiry_unix,
        l1_txid: rec.l1_txid,
        confirmations: rec.confirmations,
        required_confirmations: rec.required_confirmations,
        change_leaf_indices: rec.change_leaf_indices.clone(),
        refund_leaf_index: rec.refund_leaf_index,
        guardian_sigs: rec.guardian_sigs.clone(),
    }
}

fn melt_record_to_response(rec: &StoredMeltRecord, request_id: &str) -> MeltResponse {
    MeltResponse {
        request_id: rec
            .request_id
            .clone()
            .unwrap_or_else(|| request_id.to_string()),
        quote_id: rec.quote_id.clone(),
        state: rec.state,
        l1_txid: rec.l1_txid,
        confirmations: rec.confirmations,
        required_confirmations: rec.required_confirmations,
        change_leaf_indices: rec.change_leaf_indices.clone(),
        refund_leaf_index: rec.refund_leaf_index,
        epoch_id: rec.last_epoch_id,
        epoch_timestamp: rec.last_epoch_timestamp,
        guardian_sigs: rec.guardian_sigs.clone(),
    }
}

fn is_supplemental_quote_id(quote_id: &str) -> bool {
    quote_id.contains("_ext_")
}

/// Deterministically derive the child `PAID` quote ID for an additional confirmed deposit
/// arriving to an already-`ISSUED` (or cap-full `PAID`) quote's address (#4).
fn derive_supplemental_quote_id(
    parent_quote_id: &str,
    credited_outpoints: &[(Hash32, u32)],
) -> String {
    let mut buf = Vec::with_capacity(parent_quote_id.len() + 4 + credited_outpoints.len() * 36);
    buf.extend_from_slice(parent_quote_id.as_bytes());
    buf.extend_from_slice(&(credited_outpoints.len() as u32).to_le_bytes());
    for (txid, out_index) in credited_outpoints {
        buf.extend_from_slice(txid);
        buf.extend_from_slice(&out_index.to_le_bytes());
    }
    let digest = blake3_domain(b"scruple-ecash-supquote-v1", &buf);
    format!("{parent_quote_id}_ext_{}", hex::encode(&digest[..8]))
}

/// Indexed supplemental quote ID derivation for auto-split oversized deposits:
/// `idx == 0` matches [`derive_supplemental_quote_id`] identically for backward compatibility;
/// `idx >= 1` appends `_{idx}`.
fn derive_supplemental_quote_id_indexed(
    parent_quote_id: &str,
    credited_outpoints: &[(Hash32, u32)],
    chunk_index: usize,
) -> String {
    let base = derive_supplemental_quote_id(parent_quote_id, credited_outpoints);
    if chunk_index == 0 {
        base
    } else {
        format!("{base}_{chunk_index}")
    }
}

/// Deterministically split `total` grains into `k = ceil(total / max_mint_grains)` chunks each
/// `<= max_mint_grains` (and every chunk `>= min_mint_grains` whenever mathematically possible,
/// i.e. whenever `k * min_mint_grains <= total`), ensuring oversized single/aggregate L1 deposits
/// never strand.
fn split_deposit_amount(total: u64, min_mint_grains: u64, max_mint_grains: u64) -> Vec<u64> {
    if total == 0 || max_mint_grains == 0 || total <= max_mint_grains {
        return vec![total];
    }
    let k = total.div_ceil(max_mint_grains);
    let rem = total % max_mint_grains;
    if rem > 0
        && rem < min_mint_grains
        && (k as u128).saturating_mul(min_mint_grains as u128) <= total as u128
    {
        // Distribute evenly across all `k` chunks so every chunk lies in `[min_mint_grains, max_mint_grains]`.
        let base = total / k;
        let extra = total % k;
        return (0..k)
            .map(|i| if i < extra { base + 1 } else { base })
            .collect();
    }
    let full_chunks = (total / max_mint_grains) as usize;
    let mut chunks = vec![max_mint_grains; full_chunks];
    if rem > 0 {
        chunks.push(rem);
    }
    chunks
}

/// Deterministically plan how a confirmed deposit of `confirmed_grains` credits a primary quote
/// and/or creates supplemental `PAID` quotes (`<= max_mint_grains` each).
///
/// Returns `(primary_new_credited_grains, Vec<(supplemental_quote_id, chunk_grains)>)`.
fn plan_confirm_deposit_chunks(
    parent_quote_id: &str,
    parent_state: MintQuoteState,
    parent_credited_grains: u64,
    confirmed_grains: u64,
    credited_outpoints: &[(Hash32, u32)],
    min_mint_grains: u64,
    max_mint_grains: u64,
) -> (Option<u64>, Vec<(String, u64)>) {
    let chunks = split_deposit_amount(confirmed_grains, min_mint_grains, max_mint_grains);
    match parent_state {
        MintQuoteState::Unpaid | MintQuoteState::SeenMempool | MintQuoteState::Expired => {
            let primary = chunks[0];
            let sups = chunks[1..]
                .iter()
                .enumerate()
                .map(|(idx, &amt)| {
                    (
                        derive_supplemental_quote_id_indexed(
                            parent_quote_id,
                            credited_outpoints,
                            idx,
                        ),
                        amt,
                    )
                })
                .collect();
            (Some(primary), sups)
        }
        MintQuoteState::Paid
            if parent_credited_grains
                .checked_add(confirmed_grains)
                .map(|tot| tot <= max_mint_grains)
                .unwrap_or(false) =>
        {
            (Some(parent_credited_grains + confirmed_grains), Vec::new())
        }
        _ => {
            let sups = chunks
                .into_iter()
                .enumerate()
                .map(|(idx, amt)| {
                    (
                        derive_supplemental_quote_id_indexed(
                            parent_quote_id,
                            credited_outpoints,
                            idx,
                        ),
                        amt,
                    )
                })
                .collect();
            (None, sups)
        }
    }
}

fn decode_stark_proof(b64: &str, max_bytes: usize) -> FedResult<Vec<u8>> {
    // Reject oversized base64 strings before decoding to avoid DoS allocations.
    let max_b64 = (max_bytes * 4).div_ceil(3) + 8;
    if b64.len() > max_b64 {
        return Err(FedError::InvalidRequest(format!(
            "stark_proof_b64 exceeds max allowed size ({max_bytes} raw bytes)"
        )));
    }
    let bytes = BASE64_STD
        .decode(b64.trim().as_bytes())
        .map_err(|e| FedError::InvalidRequest(format!("invalid stark_proof_b64: {e}")))?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(FedError::InvalidRequest(format!(
            "STARK proof length {} outside 1..={max_bytes}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

fn validate_swap_shape(req: &SwapRequest, fees: &FeePolicy, limits: &MintLimits) -> FedResult<()> {
    if req.request_id.trim().is_empty() || req.request_id.len() > 128 {
        return Err(FedError::InvalidRequest(
            "request_id must be 1..=128 bytes".into(),
        ));
    }
    if req.nullifiers.len() < MIN_SWAP_INPUTS || req.nullifiers.len() > MAX_SWAP_INPUTS {
        return Err(FedError::InvalidRequest(format!(
            "nullifier count {} out of range {MIN_SWAP_INPUTS}..={MAX_SWAP_INPUTS}",
            req.nullifiers.len()
        )));
    }
    if req.out_commitments.len() > MAX_SWAP_OUTPUTS {
        return Err(FedError::InvalidRequest(format!(
            "out_commitments count {} exceeds max {MAX_SWAP_OUTPUTS}",
            req.out_commitments.len()
        )));
    }
    if req.in_lock_hashes.len() != req.nullifiers.len() {
        return Err(FedError::InvalidRequest(
            "in_lock_hashes length must equal nullifiers length".into(),
        ));
    }
    if req.recovery_hints.len() > req.out_commitments.len() {
        return Err(FedError::InvalidRequest(
            "recovery_hints count cannot exceed out_commitments count".into(),
        ));
    }
    let mut seen_nf = BTreeSet::new();
    for nf in &req.nullifiers {
        if !seen_nf.insert(*nf) {
            return Err(FedError::InvalidRequest(
                "duplicate nullifier within swap request".into(),
            ));
        }
    }
    let mut seen_cm = BTreeSet::new();
    for cm in &req.out_commitments {
        if !seen_cm.insert(*cm) {
            return Err(FedError::InvalidRequest(
                "duplicate out_commitment within swap request".into(),
            ));
        }
    }
    validate_non_negative_amount(req.fee)?;
    // H6: Enforce exact swap fee match so a Byzantine guardian cannot trick wallets into
    // burning user funds as excessive swap fees into `fee_reserve_grains`.
    if req.fee != fees.swap_fee_grains {
        return Err(FedError::InvalidRequest(format!(
            "swap fee {} does not match required swap_fee_grains {}",
            req.fee, fees.swap_fee_grains
        )));
    }
    if req.stark_proof_b64.len() > (limits.max_stark_proof_bytes * 4).div_ceil(3) + 8 {
        return Err(FedError::InvalidRequest(
            "STARK proof exceeds max_stark_proof_bytes".into(),
        ));
    }
    Ok(())
}

fn validate_melt_shape(req: &MeltRequest, limits: &MintLimits) -> FedResult<()> {
    if req.request_id.trim().is_empty() || req.request_id.len() > 128 {
        return Err(FedError::InvalidRequest(
            "request_id must be 1..=128 bytes".into(),
        ));
    }
    if req.nullifiers.len() < MIN_SWAP_INPUTS || req.nullifiers.len() > MAX_SWAP_INPUTS {
        return Err(FedError::InvalidRequest(format!(
            "nullifier count {} out of range {MIN_SWAP_INPUTS}..={MAX_SWAP_INPUTS}",
            req.nullifiers.len()
        )));
    }
    if req.out_commitments.len() > MAX_SWAP_OUTPUTS {
        return Err(FedError::InvalidRequest(format!(
            "out_commitments count {} exceeds max {MAX_SWAP_OUTPUTS}",
            req.out_commitments.len()
        )));
    }
    if req.in_lock_hashes.len() != req.nullifiers.len() {
        return Err(FedError::InvalidRequest(
            "in_lock_hashes length must equal nullifiers length".into(),
        ));
    }
    if req.recovery_hints.len() > req.out_commitments.len() {
        return Err(FedError::InvalidRequest(
            "recovery_hints count cannot exceed out_commitments count".into(),
        ));
    }
    let mut seen_nf = BTreeSet::new();
    for nf in &req.nullifiers {
        if !seen_nf.insert(*nf) {
            return Err(FedError::InvalidRequest(
                "duplicate nullifier within melt request".into(),
            ));
        }
    }
    let mut seen_cm = BTreeSet::new();
    for cm in &req.out_commitments {
        if !seen_cm.insert(*cm) {
            return Err(FedError::InvalidRequest(
                "duplicate out_commitment within melt request".into(),
            ));
        }
    }
    validate_non_negative_amount(req.fee)?;
    if req.stark_proof_b64.len() > (limits.max_stark_proof_bytes * 4).div_ceil(3) + 8 {
        return Err(FedError::InvalidRequest(
            "STARK proof exceeds max_stark_proof_bytes".into(),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_input_locks(
    federation_id: &Hash32,
    in_tree_id: u32,
    out_tree_id: u32,
    nullifiers: &[Hash32],
    out_commitments: &[Hash32],
    in_lock_hashes: &[Hash32],
    melt_amount: u64,
    fee: u64,
    bind_digest: &Hash32,
    lock_witnesses: &[scruple_cash_core::LockAuthorization],
    epoch_timestamp: u64,
) -> FedResult<()> {
    let needs_lock = in_lock_hashes.iter().any(|h| *h != BEARER_LOCK_HASH);
    if !needs_lock {
        return Ok(());
    }
    let spend_digest = compute_spend_digest(
        federation_id,
        in_tree_id,
        out_tree_id,
        nullifiers,
        out_commitments,
        melt_amount,
        fee,
        bind_digest,
    )?;
    for (idx, lock_hash) in in_lock_hashes.iter().enumerate() {
        if *lock_hash == BEARER_LOCK_HASH {
            continue;
        }
        let auth = lock_witnesses
            .iter()
            .find(|w| w.input_index == idx)
            .ok_or_else(|| {
                FedError::LockVerificationFailed(format!(
                    "missing lock authorization witness for locked input index {idx}"
                ))
            })?;
        auth.verify(lock_hash, &spend_digest, epoch_timestamp)
            .map_err(|e| FedError::LockVerificationFailed(format!("input {idx}: {e}")))?;
    }
    Ok(())
}

fn hash_mint_request(req: &MintRequest) -> Hash32 {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(&(req.quote_id.len() as u32).to_le_bytes());
    buf.extend_from_slice(req.quote_id.as_bytes());
    buf.extend_from_slice(&req.tree_id.to_le_bytes());
    buf.extend_from_slice(&(req.outputs.len() as u32).to_le_bytes());
    for o in &req.outputs {
        buf.extend_from_slice(&o.amount.to_le_bytes());
        buf.extend_from_slice(&o.lock_hash);
        buf.extend_from_slice(&o.note_id);
        if let Some(h) = &o.recovery_hint {
            buf.push(1);
            buf.extend_from_slice(&h.tag);
            buf.extend_from_slice(&(h.ciphertext.len() as u32).to_le_bytes());
            buf.extend_from_slice(&h.ciphertext);
        } else {
            buf.push(0);
        }
    }
    blake3_domain(b"scruple-ecash-mintreq-v1", &buf)
}

fn hash_swap_request(req: &SwapRequest) -> Hash32 {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(&req.in_tree_id.to_le_bytes());
    buf.extend_from_slice(&req.out_tree_id.to_le_bytes());
    buf.extend_from_slice(&(req.nullifiers.len() as u32).to_le_bytes());
    for nf in &req.nullifiers {
        buf.extend_from_slice(nf);
    }
    buf.extend_from_slice(&(req.out_commitments.len() as u32).to_le_bytes());
    for cm in &req.out_commitments {
        buf.extend_from_slice(cm);
    }
    buf.extend_from_slice(&(req.in_lock_hashes.len() as u32).to_le_bytes());
    for lh in &req.in_lock_hashes {
        buf.extend_from_slice(lh);
    }
    buf.extend_from_slice(&req.fee.to_le_bytes());
    buf.extend_from_slice(&req.bind_digest);
    blake3_domain(b"scruple-ecash-swapreq-v1", &buf)
}

fn hash_melt_request(req: &MeltRequest) -> Hash32 {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(&(req.quote_id.len() as u32).to_le_bytes());
    buf.extend_from_slice(req.quote_id.as_bytes());
    buf.extend_from_slice(&req.in_tree_id.to_le_bytes());
    buf.extend_from_slice(&req.out_tree_id.to_le_bytes());
    buf.extend_from_slice(&(req.nullifiers.len() as u32).to_le_bytes());
    for nf in &req.nullifiers {
        buf.extend_from_slice(nf);
    }
    buf.extend_from_slice(&(req.out_commitments.len() as u32).to_le_bytes());
    for cm in &req.out_commitments {
        buf.extend_from_slice(cm);
    }
    buf.extend_from_slice(&(req.in_lock_hashes.len() as u32).to_le_bytes());
    for lh in &req.in_lock_hashes {
        buf.extend_from_slice(lh);
    }
    buf.extend_from_slice(&req.fee.to_le_bytes());
    buf.extend_from_slice(&req.bind_digest);
    buf.extend_from_slice(&req.refund_note_id.unwrap_or([0u8; 32]));
    buf.extend_from_slice(&req.refund_lock_hash.unwrap_or([0u8; 32]));
    if let Some(h) = &req.refund_recovery_hint {
        buf.push(1);
        buf.extend_from_slice(&h.tag);
        buf.extend_from_slice(&(h.ciphertext.len() as u32).to_le_bytes());
        buf.extend_from_slice(&h.ciphertext);
    } else {
        buf.push(0);
    }
    blake3_domain(b"scruple-ecash-meltreq-v1", &buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple_cash_core::{
        compute_htlc_digest, compute_melt_bind_digest, compute_note_id, decrypt_recovery_hint,
        derive_multisig_keypair, derive_multisig_pubkey, encrypt_recovery_hint,
        format_address_bech32m, generate_keypair_from_seed, parse_bech32m_for_network,
        sign_message, verify_merkle_path, HtlcLock, HtlcWitness, LockAuthorization, LockDescriptor,
        LockWitness, MintOutputSpec, Note, NullifierState, ADDR_VERSION_SQISIGN_L1, TREE_DEPTH,
    };

    use crate::bft::{GuardianBftKeypair, TestDigestStarkVerifier};
    use crate::l1_tx::{Output, PartialTx};
    use crate::rpc_client::MockScrupleL1Rpc;
    use crate::vault::COLD_VAULT_ACCOUNT;

    struct TestFedFixture<V: StarkVerifier> {
        engine: FederationEngine<MockScrupleL1Rpc, V>,
        rpc: MockScrupleL1Rpc,
        cold_seeds: Vec<[u8; 64]>,
    }

    fn build_fixture<V: StarkVerifier>(
        network: Network,
        threshold: u8,
        n: u8,
        storage: FedStorage,
        verifier: V,
        customize: impl FnOnce(&mut FederationConfig),
    ) -> TestFedFixture<V> {
        let mut bft_signers = Vec::new();
        let mut descs = Vec::new();
        let mut cold_seeds = Vec::new();
        let mut hot_seeds = Vec::new();

        for i in 0..n {
            let bft_kp = GuardianBftKeypair::from_seed(i, &[i + 10; 32]);
            let cold_seed = [i + 50; 64];
            let hot_seed = [i + 100; 64];
            let cold_pk0 = derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0);
            let hot_pk0 = derive_multisig_pubkey(&hot_seed, crate::vault::HOT_POOL_ACCOUNT, 0);
            descs.push(GuardianDescriptor {
                guardian_id: i,
                name: format!("g{i}"),
                url: format!("https://g{i}.{}.scruple.test", network.as_str()),
                mldsa65_pk: bft_kp.public_key.to_vec(),
                cold_master_pk: cold_pk0,
                hot_master_pk: hot_pk0,
            });
            bft_signers.push(bft_kp);
            cold_seeds.push(cold_seed);
            hot_seeds.push(hot_seed);
        }

        let mut cfg =
            FederationConfig::default_for_network(network, threshold, descs.clone(), 1_800_000_000);
        customize(&mut cfg);
        let quorum = GuardianQuorum::new(threshold, &descs, bft_signers).unwrap();
        let vault_keys =
            VaultKeyManager::from_seeds_for_setup(network, threshold, &cold_seeds, hot_seeds, 4)
                .unwrap();
        let rpc = MockScrupleL1Rpc::new(network);
        let engine =
            FederationEngine::new(cfg, quorum, vault_keys, storage, rpc.clone(), verifier).unwrap();
        TestFedFixture {
            engine,
            rpc,
            cold_seeds,
        }
    }

    fn fund_and_mint_note<V: StarkVerifier>(
        fx: &TestFedFixture<V>,
        amount: u64,
        secret: Hash32,
        lock_hash: Hash32,
        with_hint: bool,
    ) -> (Note, u32, MintResponse) {
        let q = fx
            .engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: amount,
            })
            .unwrap();
        let (ver, hash) = parse_bech32m_for_network(&q.address, fx.engine.network()).unwrap();
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new(ver, hash, amount)]);
        let confs = fx.engine.info().unwrap().l1_policy.standard_confirmations;
        fx.rpc.mine_empty_blocks(confs);
        fx.engine.tick_l1_sync().unwrap();

        let tree_id = fx.engine.info().unwrap().trees.active_tree_id;
        let note = Note::new(
            fx.engine.federation_id(),
            tree_id,
            amount,
            lock_hash,
            secret,
        )
        .unwrap();
        let hint = if with_hint {
            Some(encrypt_recovery_hint(&secret, amount, &lock_hash).unwrap())
        } else {
            None
        };
        let resp = fx
            .engine
            .mint(MintRequest {
                quote_id: q.quote_id,
                tree_id,
                outputs: vec![MintOutputSpec {
                    amount,
                    lock_hash,
                    note_id: note.note_id(),
                    recovery_hint: hint,
                }],
            })
            .unwrap();
        (note, resp.leaf_indices[0], resp)
    }

    #[test]
    fn full_mint_swap_restore_idempotency_cross_tree_and_sunset_pruning() {
        let fx = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |_| {},
        );
        let info = fx.engine.info().unwrap();
        assert_eq!(info.network, Network::Testnet);
        assert_eq!(info.custody.threshold, 3);
        assert_eq!(info.custody.guardians_total, 4);
        assert!(info.custody.cold_vault_addrs[0].starts_with("txsl1z"));
        assert!(info.custody.hot_pool_addrs[0].starts_with("txsl1z"));

        // 1. Mint note with recovery hint & verify ML-DSA-65 attestation + subtree sync + restore.
        let secret1 = [0x11u8; 32];
        let (note1, idx1, mint_resp) =
            fund_and_mint_note(&fx, 100_000, secret1, BEARER_LOCK_HASH, true);
        assert_eq!(idx1, 0);
        assert_eq!(mint_resp.guardian_sigs.len(), 3);

        // Verify ML-DSA-65 quorum attestation on merkle_root & merkle_path & 1,024-leaf subtree.
        let root_resp = fx.engine.merkle_root(0).unwrap();
        let att = EpochAttestation {
            federation_id: fx.engine.federation_id(),
            epoch_id: root_resp.epoch_id,
            epoch_timestamp: root_resp.epoch_timestamp,
            tree_id: 0,
            leaf_count: root_resp.leaf_count,
            anchor_root: root_resp.anchor_root,
        };
        fx.engine
            .quorum()
            .verify_epoch_attestation(&att, &root_resp.guardian_sigs)
            .unwrap();

        let path_resp = fx.engine.merkle_path(0, idx1).unwrap();
        let path_arr: [Hash32; TREE_DEPTH] = path_resp.siblings.try_into().unwrap();
        assert!(verify_merkle_path(
            &note1.commitment().unwrap(),
            idx1,
            &path_arr,
            &root_resp.anchor_root
        ));

        let sub = fx.engine.merkle_subtree(0, 0).unwrap();
        assert_eq!(sub.leaves.len(), 1024);
        assert_eq!(sub.upper_siblings.len(), TREE_DEPTH - 10);

        // Mint idempotency: identical retry returns cached response; conflicting outputs -> 409.
        let hint1 = encrypt_recovery_hint(&secret1, 100_000, &BEARER_LOCK_HASH).unwrap();
        let mint_retry = fx
            .engine
            .mint(MintRequest {
                quote_id: mint_resp.quote_id.clone(),
                tree_id: 0,
                outputs: vec![MintOutputSpec {
                    amount: 100_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: note1.note_id(),
                    recovery_hint: Some(hint1.clone()),
                }],
            })
            .unwrap();
        assert_eq!(mint_retry, mint_resp);

        let mint_conflict = fx.engine.mint(MintRequest {
            quote_id: mint_resp.quote_id,
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 100_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: [0xEEu8; 32],
                recovery_hint: None,
            }],
        });
        assert!(matches!(mint_conflict, Err(FedError::Conflict(_))));

        // Restore recovery hint.
        let restored = fx
            .engine
            .restore(RestoreRequest {
                hint_tags: vec![hint1.tag, [0x99u8; 16]],
            })
            .unwrap();
        assert_eq!(restored.hints.len(), 1);
        let dec_pt = decrypt_recovery_hint(&secret1, &restored.hints[0].ciphertext).unwrap();
        assert_eq!(dec_pt.amount, 100_000);

        // 2. Rotate tree 0 -> RETIRED, open tree 1 -> ACTIVE, then execute a cross-tree swap!
        assert_eq!(fx.engine.maybe_rotate_active_tree(true).unwrap(), Some(1));
        assert_eq!(fx.engine.info().unwrap().trees.active_tree_id, 1);
        assert_eq!(fx.engine.info().unwrap().trees.retired_trees.len(), 1);

        let secret2 = [0x22u8; 32];
        let note2 = Note::new_bearer(fx.engine.federation_id(), 1, 99_999, secret2).unwrap();
        let hint2 = encrypt_recovery_hint(&secret2, 99_999, &BEARER_LOCK_HASH).unwrap();
        let nf1 = note1.nullifier().unwrap();
        let cm2 = note2.commitment().unwrap();
        let bind_digest =
            compute_swap_bind_digest("req_swap_cross_1", std::slice::from_ref(&hint2));
        let stmt = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 1,
            anchor_root: root_resp.anchor_root,
            nullifiers: vec![nf1],
            out_commitments: vec![cm2],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 1,
            bind_digest,
        };
        let proof_b64 = BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt));

        // Tampered bind_digest must fail.
        let mut bad_req = SwapRequest {
            request_id: "req_swap_cross_1".into(),
            in_tree_id: 0,
            out_tree_id: 1,
            anchor_root: root_resp.anchor_root,
            nullifiers: vec![nf1],
            out_commitments: vec![cm2],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 1,
            bind_digest: [0xFF; 32],
            stark_proof_b64: proof_b64.clone(),
            lock_witnesses: vec![],
            recovery_hints: vec![hint2.clone()],
        };
        assert!(fx.engine.swap(bad_req.clone()).is_err());

        // Valid cross-tree swap succeeds!
        bad_req.bind_digest = bind_digest;
        let swap_resp = fx.engine.swap(bad_req.clone()).unwrap();
        assert_eq!(swap_resp.out_tree_id, 1);
        assert_eq!(swap_resp.leaf_indices, vec![0]);

        // Idempotent retry by request_id AND by nullifiers[0] returns exact cached SwapResponse!
        let swap_retry = fx.engine.swap(bad_req.clone()).unwrap();
        assert_eq!(swap_retry, swap_resp);

        // Conflicting retry with same nullifier[0] -> 409 Conflict.
        let mut conflict_req = bad_req;
        conflict_req.out_commitments = vec![[0x77; 32]];
        assert!(matches!(
            fx.engine.swap(conflict_req),
            Err(FedError::Conflict(_))
        ));

        // Check nullifier state in tree 0 -> SPENT.
        let cs = fx
            .engine
            .check_state(CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf1, [0xAA; 32]],
            })
            .unwrap();
        assert_eq!(
            cs.states,
            vec![NullifierState::Spent, NullifierState::Unspent]
        );

        // 3. Sunset pruning of retired tree 0!
        assert!(fx.engine.prune_sunset_tree(0).is_err()); // Before sunset -> rejected!
        let sunset = fx.engine.info().unwrap().trees.retired_trees[0].sunset_unix;
        fx.engine.set_consensus_timestamp_for_test(sunset).unwrap();
        let snap = fx.engine.prune_sunset_tree(0).unwrap();
        assert_eq!(snap.tree_id, 0);
        assert_eq!(snap.pruned_spent_nullifiers, 1);
        assert_eq!(snap.pruned_recovery_hints, 1);
        assert!(matches!(
            fx.engine.merkle_root(0),
            Err(FedError::PrunedTree(0))
        ));
        let cs_pruned = fx
            .engine
            .check_state(CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf1],
            })
            .unwrap();
        assert_eq!(cs_pruned.states, vec![NullifierState::Pruned]);
    }

    #[test]
    fn late_deposit_automatically_reopens_expired_quote_within_30_days() {
        let fx = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |_| {},
        );
        let q = fx
            .engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 250_000,
            })
            .unwrap();
        // Advance past expiry_unix -> EXPIRED.
        fx.engine
            .set_consensus_timestamp_for_test(q.expiry_unix + 60)
            .unwrap();
        let rep1 = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(rep1.deposits_expired, 1);
        assert_eq!(
            fx.engine.get_mint_quote(&q.quote_id).unwrap().state,
            MintQuoteState::Expired
        );

        // 15 days later (still within 30-day monitor_until_unix!), L1 payment arrives & confirms!
        fx.engine
            .set_consensus_timestamp_for_test(q.expiry_unix + 15 * 86_400)
            .unwrap();
        let (ver, hash) = parse_bech32m_for_network(&q.address, Network::Testnet).unwrap();
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new(ver, hash, 240_000)]);
        fx.rpc.mine_empty_blocks(6);
        let rep2 = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(rep2.late_deposits_reopened, 1);

        let updated = fx.engine.get_mint_quote(&q.quote_id).unwrap();
        assert_eq!(updated.state, MintQuoteState::Paid);
        assert_eq!(updated.credited_grains, 240_000);

        // User can now mint the credited late deposit with zero fund loss!
        let resp = fx
            .engine
            .mint(MintRequest {
                quote_id: q.quote_id,
                tree_id: 0,
                outputs: vec![MintOutputSpec {
                    amount: 240_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: compute_note_id(&[0x44; 32]),
                    recovery_hint: None,
                }],
            })
            .unwrap();
        assert_eq!(resp.leaf_indices, vec![0]);
    }

    #[test]
    fn confirmation_gated_melt_reorg_retry_rbf_bump_and_confirm() {
        let fx = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.rbf_retry_interval_secs = 300;
                cfg.rbf_fee_step_grains = 2_000;
            },
        );

        // Deposit 500_000 grains (routes into Hot Pool since Hot Pool < cap) & mint note.
        let secret_in = [0x31u8; 32];
        let (note_in, _idx, mint_resp) =
            fund_and_mint_note(&fx, 500_000, secret_in, BEARER_LOCK_HASH, false);
        let nf_in = note_in.nullifier().unwrap();

        // Cross-network melt address (Mainnet xsl1p... on Testnet) MUST be rejected!
        let mainnet_addr =
            format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &[0x88; 32]);
        assert!(fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: mainnet_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .is_err());

        // Valid Testnet melt quote for 100_000 grains + 5_000 fee_reserve = 105_000 melt_amount.
        let rx_hash = [0x88u8; 32];
        let rx_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();

        let secret_change = [0x32u8; 32];
        let change_note =
            Note::new_bearer(fx.engine.federation_id(), 0, 395_000, secret_change).unwrap();
        let cm_change = change_note.commitment().unwrap();
        let bind_digest = compute_melt_bind_digest(
            "req_melt_1",
            &mq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            mq.amount_grains,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let stmt = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf_in],
            out_commitments: vec![cm_change],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: mq.amount_grains + mq.fee_reserve_grains,
            fee: 0,
            bind_digest,
        };
        let proof_b64 = BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt));
        let melt_req = MeltRequest {
            request_id: "req_melt_1".into(),
            quote_id: mq.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf_in],
            out_commitments: vec![cm_change],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest,
            stark_proof_b64: proof_b64,
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        };

        // 1. Submit melt -> PENDING, nullifier strictly PENDING, change NOT appended yet!
        let mresp = fx.engine.melt(melt_req.clone()).unwrap();
        assert_eq!(mresp.state, MeltState::Pending);
        assert_eq!(
            fx.engine
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf_in],
                })
                .unwrap()
                .states,
            vec![NullifierState::Pending]
        );
        assert_eq!(fx.engine.merkle_root(0).unwrap().leaf_count, 1);

        // 2. tick_melt_batch broadcasts TxAuth::Multisig -> BROADCAST, nullifier STILL PENDING!
        let brep = fx.engine.tick_melt_batch().unwrap();
        assert_eq!(brep.melts_broadcast, 1);
        let orig_txid = brep.l1_txid.unwrap();
        assert_eq!(
            fx.engine.get_melt_quote(&mq.quote_id).unwrap().state,
            MeltState::Broadcast
        );
        assert_eq!(
            fx.engine
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf_in],
                })
                .unwrap()
                .states,
            vec![NullifierState::Pending]
        );

        // 3. Mine 3 blocks (< 6 standard confs): nullifier STILL PENDING!
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(2);
        fx.engine.tick_l1_sync().unwrap();
        assert_eq!(
            fx.engine
                .get_melt_quote(&mq.quote_id)
                .unwrap()
                .confirmations,
            3
        );
        assert_eq!(
            fx.engine
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf_in],
                })
                .unwrap()
                .states,
            vec![NullifierState::Pending]
        );

        // 4. L1 reorg rolls back those 3 blocks! tick_l1_sync deterministically re-broadcasts tx!
        fx.rpc.simulate_reorg(3, 1);
        let reorg_rep = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(reorg_rep.batches_retried, 1);
        assert!(fx.rpc.get_tx(&orig_txid).unwrap().is_some());

        // 5. Stall in mempool past rbf_retry_interval_secs -> FSS-RBF bump_tx replaces tx!
        let cur_ts = fx.engine.info().unwrap().epoch_timestamp;
        fx.engine
            .set_consensus_timestamp_for_test(cur_ts + 400)
            .unwrap();
        let rbf_rep = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(rbf_rep.batches_rbf_bumped, 1);
        let bumped_txid = fx
            .engine
            .get_melt_quote(&mq.quote_id)
            .unwrap()
            .l1_txid
            .unwrap();
        assert_ne!(bumped_txid, orig_txid);

        // 6. Mine bumped tx + 5 more blocks (6 confirmations) -> CONFIRMED + SPENT + change appended!
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(5);
        let conf_rep = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(conf_rep.batches_confirmed, 1);

        let final_q = fx.engine.get_melt_quote(&mq.quote_id).unwrap();
        assert_eq!(final_q.state, MeltState::Confirmed);
        assert_eq!(final_q.confirmations, 6);
        assert_eq!(final_q.change_leaf_indices, vec![1]);
        assert_eq!(fx.engine.merkle_root(0).unwrap().leaf_count, 2);
        assert_eq!(
            fx.engine
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf_in],
                })
                .unwrap()
                .states,
            vec![NullifierState::Spent]
        );

        // Idempotent retry of melt() returns live CONFIRMED state + change_leaf_indices!
        let retry_resp = fx.engine.melt(melt_req).unwrap();
        assert_eq!(retry_resp.state, MeltState::Confirmed);
        assert_eq!(retry_resp.change_leaf_indices, vec![1]);
    }

    #[test]
    fn timed_out_melt_anti_zombie_sweep_and_zero_change_refund_both_paths() {
        let fx = build_fixture(
            Network::Devnet,
            1,
            1,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.l1_policy.melt_timeout_secs = 600;
            },
        );
        // Seed a small operator L1 fee-reserve UTXO in the Hot Pool (no eCash liabilities minted)
        // so anti-zombie sweep miner fees are absorbed by federation equity, keeping user reserves 100% backed.
        let hot0_addr = fx.engine.info().unwrap().custody.hot_pool_addrs[0].clone();
        let (hot0_ver, hot0_hash) = parse_bech32m_for_network(&hot0_addr, Network::Devnet).unwrap();
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new(hot0_ver, hot0_hash, 50_000)]);
        fx.rpc.mine_empty_blocks(2);
        fx.engine.tick_l1_sync().unwrap();

        // --- Path A: Clean Un-spend with change == 0 (k_out == 0) ---
        let secret_a = [0xA1u8; 32];
        let (note_a, _, mint_a) =
            fund_and_mint_note(&fx, 105_000, secret_a, BEARER_LOCK_HASH, false);
        let nf_a = note_a.nullifier().unwrap();

        let rx_hash = [0x91u8; 32];
        let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq_a = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr.clone(),
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let bd_a = compute_melt_bind_digest(
            "req_zero_change_a",
            &mq_a.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let stmt_a = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_a.new_root,
            nullifiers: vec![nf_a],
            out_commitments: vec![], // change == 0!
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd_a,
        };
        fx.engine
            .melt(MeltRequest {
                request_id: "req_zero_change_a".into(),
                quote_id: mq_a.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_a.new_root,
                nullifiers: vec![nf_a],
                out_commitments: vec![],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd_a,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&stmt_a)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();

        let brep_a = fx.engine.tick_melt_batch().unwrap();
        let txid_a = brep_a.l1_txid.unwrap();
        // Evict melt tx from mempool & exceed melt_timeout_secs!
        assert!(fx.rpc.evict_from_mempool(&txid_a));
        let now = fx.engine.info().unwrap().epoch_timestamp;
        fx.engine
            .set_consensus_timestamp_for_test(now + 700)
            .unwrap();

        // First sync triggers mandatory anti-zombie self-spend (NOT refunded yet!).
        let inv_rep = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(inv_rep.batches_invalidating, 1);
        assert_eq!(inv_rep.batches_refunded, 0);
        assert_eq!(
            fx.engine.get_melt_quote(&mq_a.quote_id).unwrap().state,
            MeltState::Broadcast
        );

        // Mine anti-zombie self-spend to standard_confirmations (Devnet = 2 blocks) -> REFUNDED!
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(1);
        let ref_rep = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(ref_rep.batches_refunded, 1);
        assert_eq!(
            fx.engine.get_melt_quote(&mq_a.quote_id).unwrap().state,
            MeltState::Refunded
        );
        // Nullifier cleanly released back to UNSPENT!
        assert_eq!(
            fx.engine
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf_a],
                })
                .unwrap()
                .states,
            vec![NullifierState::Unspent]
        );

        // --- Path B: BFT Refund-Note Mint with change == 0 and committed refund_note_id ---
        let secret_b = [0xB2u8; 32];
        let refund_secret = [0xB3u8; 32];
        let refund_note_id = compute_note_id(&refund_secret);
        let (note_b, _, mint_b) =
            fund_and_mint_note(&fx, 105_000, secret_b, BEARER_LOCK_HASH, false);
        let nf_b = note_b.nullifier().unwrap();
        let mq_b = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let refund_hint_b =
            encrypt_recovery_hint(&refund_secret, 105_000, &BEARER_LOCK_HASH).unwrap();
        let bd_b = compute_melt_bind_digest_with_refund(
            "req_zero_change_b",
            &mq_b.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &refund_note_id,
            &BEARER_LOCK_HASH,
            &[],
            Some(&refund_hint_b),
        );
        let stmt_b = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_b.new_root,
            nullifiers: vec![nf_b],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd_b,
        };
        fx.engine
            .melt(MeltRequest {
                request_id: "req_zero_change_b".into(),
                quote_id: mq_b.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_b.new_root,
                nullifiers: vec![nf_b],
                out_commitments: vec![],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd_b,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&stmt_b)),
                lock_witnesses: vec![],
                refund_note_id: Some(refund_note_id),
                refund_lock_hash: Some(BEARER_LOCK_HASH),
                refund_recovery_hint: Some(refund_hint_b.clone()),
                recovery_hints: vec![],
            })
            .unwrap();

        let brep_b = fx.engine.tick_melt_batch().unwrap();
        assert!(fx.rpc.evict_from_mempool(&brep_b.l1_txid.unwrap()));
        let now2 = fx.engine.info().unwrap().epoch_timestamp;
        fx.engine
            .set_consensus_timestamp_for_test(now2 + 700)
            .unwrap();
        fx.engine.tick_l1_sync().unwrap();
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(1);
        fx.engine.tick_l1_sync().unwrap();

        let q_b = fx.engine.get_melt_quote(&mq_b.quote_id).unwrap();
        assert_eq!(q_b.state, MeltState::Refunded);
        let refund_leaf_idx = q_b.refund_leaf_index.expect("Path B mints refund note");
        assert_eq!(
            fx.engine
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf_b],
                })
                .unwrap()
                .states,
            vec![NullifierState::Spent]
        );
        // Verify minted refund note authenticates cleanly in the Merkle tree!
        let expected_refund_cm = compute_commitment(
            &fx.engine.federation_id(),
            0,
            105_000,
            &BEARER_LOCK_HASH,
            &refund_note_id,
        )
        .unwrap();
        let path = fx.engine.merkle_path(0, refund_leaf_idx).unwrap();
        let arr: [Hash32; TREE_DEPTH] = path.siblings.try_into().unwrap();
        assert!(verify_merkle_path(
            &expected_refund_cm,
            refund_leaf_idx,
            &arr,
            &path.anchor_root
        ));
        // C2: verify Path B refund note's recovery hint was persisted in RECOVERY_HINTS_TABLE
        // keyed to `(0, refund_leaf_idx)` and is recoverable via `/v1/restore`!
        let restored = fx
            .engine
            .restore(RestoreRequest {
                hint_tags: vec![refund_hint_b.tag],
            })
            .unwrap();
        assert_eq!(restored.hints.len(), 1);
        assert_eq!(restored.hints[0].tree_id, 0);
        assert_eq!(restored.hints[0].leaf_index, refund_leaf_idx);
        let dec = decrypt_recovery_hint(&refund_secret, &restored.hints[0].ciphertext).unwrap();
        assert_eq!(dec.amount, 105_000);
        assert_eq!(dec.lock_hash, BEARER_LOCK_HASH);
    }

    #[test]
    fn direct_to_cold_deposit_routing_awaiting_refill_and_airgap_qr_refill() {
        let fx = build_fixture(
            Network::Mainnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                // Set hot_pool_cap_grains low so a 1_000_000 deposit routes DIRECTLY to Cold Vault!
                cfg.hot_signer_policy.hot_pool_cap_grains = 200_000;
            },
        );
        // Seed a small operator L1 fee-reserve UTXO in the Cold Vault (no eCash liabilities minted)
        // so Cold -> Hot refill miner fees are covered by federation equity without creating a reserve deficit.
        let cold0_addr = fx.engine.info().unwrap().custody.cold_vault_addrs[0].clone();
        let (cold0_ver, cold0_hash) =
            parse_bech32m_for_network(&cold0_addr, Network::Mainnet).unwrap();
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new(cold0_ver, cold0_hash, 20_000)]);
        fx.rpc.mine_empty_blocks(6);
        fx.engine.tick_l1_sync().unwrap();

        let secret = [0xC1u8; 32];
        let (note, _, mint_resp) =
            fund_and_mint_note(&fx, 1_000_000, secret, BEARER_LOCK_HASH, false);
        let solv = fx.engine.solvency_snapshot().unwrap();
        assert_eq!(solv.confirmed_cold_utxos_grains, 1_020_000);
        assert_eq!(solv.confirmed_hot_utxos_grains, 0);
        assert!(solv.is_solvent);

        // User requests melt of 100_000 grains while Hot Pool is empty -> AWAITING_REFILL!
        let rx_hash = [0x77; 32];
        let rx_addr = format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let nf = note.nullifier().unwrap();
        let cm_chg = Note::new_bearer(fx.engine.federation_id(), 0, 895_000, [0xC2; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd = compute_melt_bind_digest(
            "req_refill_melt",
            &mq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let stmt = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd,
        };
        let mresp = fx
            .engine
            .melt(MeltRequest {
                request_id: "req_refill_melt".into(),
                quote_id: mq.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![nf],
                out_commitments: vec![cm_chg],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd,
                stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();
        assert_eq!(mresp.state, MeltState::AwaitingRefill);

        // Air-gapped Cold -> Hot refill via xslms1:p: QR workflow!
        let refill = fx.engine.export_cold_refill(180_000).unwrap();
        assert!(refill.xslms_qr.starts_with("xslms1:p:"));
        let (net, mut ptx) = PartialTx::from_xslms_qr(&refill.xslms_qr).unwrap();
        assert_eq!(net, Network::Mainnet);

        // Offline guardians (3-of-4) cosign spent Cold Vault indices with Cold seeds.
        for seed in fx.cold_seeds.iter().take(3) {
            for idx in [0u32, 1u32] {
                let (pk, sk) = derive_multisig_keypair(seed, COLD_VAULT_ACCOUNT, idx);
                ptx.add_partial_sig(&pk, &sk).unwrap();
            }
        }
        let refill_tx = ptx.finalize().unwrap();
        fx.rpc.submit_tx(&refill_tx, false).unwrap();
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(5);
        fx.engine.tick_l1_sync().unwrap();

        // Now tick_melt_batch broadcasts the previously AWAITING_REFILL melt!
        let brep = fx.engine.tick_melt_batch().unwrap();
        assert_eq!(brep.melts_broadcast, 1);
        assert_eq!(
            fx.engine.get_melt_quote(&mq.quote_id).unwrap().state,
            MeltState::Broadcast
        );
    }

    #[test]
    fn htlc_locktime_evaluated_strictly_against_bft_consensus_clock_and_persists_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("fed.redb");

        let fx = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::open(&db_path).unwrap(),
            TestDigestStarkVerifier,
            |_| {},
        );
        let (rx_pk, _rx_sk) = generate_keypair_from_seed([0xD1; 32]);
        let (rf_pk, rf_sk) = generate_keypair_from_seed([0xD2; 32]);
        let locktime = 1_800_000_500u64;
        let htlc = HtlcLock {
            htlc_digest: compute_htlc_digest(&[0x55; 32]),
            receiver_pk: rx_pk,
            locktime,
            refund_pk: rf_pk,
        };
        let lock_hash = htlc.lock_hash();

        let (note, _, mint_resp) = fund_and_mint_note(&fx, 50_000, [0xD3; 32], lock_hash, false);
        let nf = note.nullifier().unwrap();
        let cm_out = Note::new_bearer(fx.engine.federation_id(), 0, 49_999, [0xD4; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd = compute_swap_bind_digest("req_htlc_refund", &[]);
        let spend_digest = compute_spend_digest(
            &fx.engine.federation_id(),
            0,
            0,
            &[nf],
            &[cm_out],
            0,
            1,
            &bd,
        )
        .unwrap();
        let rf_sig = sign_message(&rf_sk, &spend_digest).unwrap();
        let stmt = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![lock_hash],
            melt_amount: 0,
            fee: 1,
            bind_digest: bd,
        };
        let req = SwapRequest {
            request_id: "req_htlc_refund".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![lock_hash],
            fee: 1,
            bind_digest: bd,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![LockAuthorization {
                input_index: 0,
                descriptor: LockDescriptor::Htlc(htlc),
                witness: LockWitness::Htlc(HtlcWitness::Refund { sig: rf_sig }),
            }],
            recovery_hints: vec![],
        };

        // Before consensus clock reaches locktime -> rejected!
        assert!(matches!(
            fx.engine.swap(req.clone()),
            Err(FedError::LockVerificationFailed(_))
        ));

        // Advance BFT consensus clock across two epochs (clamped +300s max per epoch despite Byzantine outlier!).
        let ts1 = fx
            .engine
            .advance_consensus_clock(&[1_800_000_250, 1_800_000_260, 1_800_000_270, 9_999_999_999])
            .unwrap();
        assert_eq!(ts1, 1_800_000_270);
        let ts2 = fx
            .engine
            .advance_consensus_clock(&[1_800_000_500, 1_800_000_505, 1_800_000_510])
            .unwrap();
        assert_eq!(ts2, 1_800_000_505);

        // Now HTLC refund succeeds!
        let resp = fx.engine.swap(req).unwrap();
        assert_eq!(resp.leaf_indices, vec![1]);

        // Re-open on-disk redb database to verify 100% ACID durability across restart!
        let fed_id_before = fx.engine.federation_id();
        drop(fx);
        let fx_reopened = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::open(&db_path).unwrap(),
            TestDigestStarkVerifier,
            |_| {},
        );
        assert_eq!(fx_reopened.engine.federation_id(), fed_id_before);
        assert_eq!(fx_reopened.engine.merkle_root(0).unwrap().leaf_count, 2);
        assert_eq!(
            fx_reopened
                .engine
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf],
                })
                .unwrap()
                .states,
            vec![NullifierState::Spent]
        );
    }

    #[test]
    fn dsproof_pauses_fast_confirmations_and_real_scruple_cash_zk_stark_swap() {
        let fx = build_fixture(
            Network::Devnet,
            1,
            1,
            FedStorage::in_memory().unwrap(),
            ScrupleCashZkVerifier,
            |cfg| {
                cfg.l1_policy.fast_confirmations = Some(1);
                cfg.l1_policy.fast_mint_max_grains = 100_000;
            },
        );

        // 1. Double-spend fraud proof on mempool deposit pauses fast_confirmations.
        let q_ds = fx
            .engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 50_000,
            })
            .unwrap();
        let (ver, hash) = parse_bech32m_for_network(&q_ds.address, Network::Devnet).unwrap();
        let mp_txid = fx
            .rpc
            .inject_mempool_deposit(vec![Output::new(ver, hash, 50_000)], 1);
        fx.rpc.inject_dsproof("0:999999:1", &mp_txid, &[0xFF; 32]);
        let ds_rep = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(ds_rep.deposits_double_spend_detected, 1);
        assert_eq!(
            fx.engine.get_mint_quote(&q_ds.quote_id).unwrap().state,
            MintQuoteState::DoubleSpendDetected
        );
        assert_eq!(fx.engine.info().unwrap().l1_policy.fast_confirmations, None);
        fx.rpc.clear_dsproofs();

        // 2. End-to-end swap verified by the REAL Winterfell FRI STARK verifier (`ScrupleCashZkVerifier`)!
        let secret_in = [0xE1u8; 32];
        let (note_in, leaf_idx, mint_resp) =
            fund_and_mint_note(&fx, 80_000, secret_in, BEARER_LOCK_HASH, false);
        let path_resp = fx.engine.merkle_path(0, leaf_idx).unwrap();
        let merkle_path: [Hash32; TREE_DEPTH] = path_resp.siblings.try_into().unwrap();

        let secret_out = [0xE2u8; 32];
        let note_out = Note::new_bearer(fx.engine.federation_id(), 0, 79_999, secret_out).unwrap();
        let nf_in = note_in.nullifier().unwrap();
        let cm_out = note_out.commitment().unwrap();
        let bd = compute_swap_bind_digest("req_real_stark_swap", &[]);

        let zk_pub = scruple_cash_zk::SwapMeltPublicInputs {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf_in],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 1,
            bind_digest: bd,
        };
        let zk_wit = scruple_cash_zk::SwapMeltWitness {
            inputs: vec![scruple_cash_zk::InputNoteWitness {
                secret: secret_in,
                amount: 80_000,
                leaf_index: leaf_idx,
                merkle_path,
            }],
            outputs: vec![scruple_cash_zk::OutputNoteWitness {
                out_note_id: note_out.note_id(),
                out_amount: 79_999,
                out_lock_hash: BEARER_LOCK_HASH,
            }],
        };
        let real_proof = scruple_cash_zk::prove_swap_melt(&zk_pub, &zk_wit).unwrap();
        let proof_b64 = BASE64_STD.encode(real_proof.as_bytes());

        let swap_resp = fx
            .engine
            .swap(SwapRequest {
                request_id: "req_real_stark_swap".into(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![nf_in],
                out_commitments: vec![cm_out],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 1,
                bind_digest: bd,
                stark_proof_b64: proof_b64,
                lock_witnesses: vec![],
                recovery_hints: vec![],
            })
            .unwrap();
        assert_eq!(swap_resp.leaf_indices, vec![1]);
    }

    #[test]
    fn path_a_refunded_note_can_be_remelted_while_old_request_id_stays_idempotent() {
        let fx = build_fixture(
            Network::Devnet,
            1,
            1,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.l1_policy.melt_timeout_secs = 600;
            },
        );
        // Seed equity buffer for anti-zombie sweep miner fee.
        let hot0_addr = fx.engine.info().unwrap().custody.hot_pool_addrs[0].clone();
        let (hot0_ver, hot0_hash) = parse_bech32m_for_network(&hot0_addr, Network::Devnet).unwrap();
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new(hot0_ver, hot0_hash, 50_000)]);
        fx.rpc.mine_empty_blocks(2);
        fx.engine.tick_l1_sync().unwrap();

        let (note, _, mint_resp) =
            fund_and_mint_note(&fx, 105_000, [0xF1; 32], BEARER_LOCK_HASH, false);
        let nf = note.nullifier().unwrap();
        let rx_hash = [0x92u8; 32];
        let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);

        // First melt times out and recovers via Path A (clean un-spend).
        let mq1 = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr.clone(),
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let bd1 = compute_melt_bind_digest(
            "req_remelt_old",
            &mq1.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let stmt1 = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd1,
        };
        let req1 = MeltRequest {
            request_id: "req_remelt_old".into(),
            quote_id: mq1.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bd1,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt1)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        };
        fx.engine.melt(req1.clone()).unwrap();
        let brep1 = fx.engine.tick_melt_batch().unwrap();
        assert!(fx.rpc.evict_from_mempool(&brep1.l1_txid.unwrap()));
        let now = fx.engine.info().unwrap().epoch_timestamp;
        fx.engine
            .set_consensus_timestamp_for_test(now + 700)
            .unwrap();
        fx.engine.tick_l1_sync().unwrap();
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(1);
        fx.engine.tick_l1_sync().unwrap();
        assert_eq!(
            fx.engine.get_melt_quote(&mq1.quote_id).unwrap().state,
            MeltState::Refunded
        );

        // Retrying the OLD request_id still returns idempotent Refunded!
        assert_eq!(fx.engine.melt(req1).unwrap().state, MeltState::Refunded);

        // Re-melting the SAME recovered note under a brand-new quote_id + request_id succeeds!
        let mq2 = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let bd2 = compute_melt_bind_digest(
            "req_remelt_new",
            &mq2.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let stmt2 = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd2,
        };
        let resp2 = fx
            .engine
            .melt(MeltRequest {
                request_id: "req_remelt_new".into(),
                quote_id: mq2.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![nf],
                out_commitments: vec![],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd2,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&stmt2)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();
        assert_eq!(resp2.state, MeltState::Pending);

        fx.engine.tick_melt_batch().unwrap();
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(1);
        fx.engine.tick_l1_sync().unwrap();
        assert_eq!(
            fx.engine.get_melt_quote(&mq2.quote_id).unwrap().state,
            MeltState::Confirmed
        );
    }

    #[test]
    fn tree_rotation_deferred_while_inflight_melt_targets_active_tree() {
        let fx = build_fixture(
            Network::Devnet,
            1,
            1,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                // Trigger automatic age-based rotation after 1 epoch!
                cfg.max_tree_age_epochs = Some(1);
            },
        );

        let (note, _, mint_resp) =
            fund_and_mint_note(&fx, 200_000, [0xF2; 32], BEARER_LOCK_HASH, false);
        // After the mint (epoch 1), max_tree_age_epochs=1 already rotated active_tree_id to 1.
        // Mint one more note in tree 1, wait — let's test explicitly with a fresh tree:
        assert_eq!(fx.engine.info().unwrap().trees.active_tree_id, 1);

        let (note1, _, mint1) =
            fund_and_mint_note(&fx, 200_000, [0xF3; 32], BEARER_LOCK_HASH, false);
        // Tree 1 rotated to tree 2 on mint; test starting an in-flight melt on active_tree_id = 2!
        let _ = (note, mint_resp);
        let active_id = fx.engine.info().unwrap().trees.active_tree_id;
        assert_eq!(active_id, 2);

        let rx_hash = [0x93u8; 32];
        let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let nf1 = note1.nullifier().unwrap();
        let chg_note =
            Note::new_bearer(fx.engine.federation_id(), active_id, 95_000, [0xF4; 32]).unwrap();
        let cm_chg = chg_note.commitment().unwrap();
        let bd = compute_melt_bind_digest(
            "req_rot_defer",
            &mq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let stmt = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 1,
            out_tree_id: active_id,
            anchor_root: mint1.new_root,
            nullifiers: vec![nf1],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd,
        };
        fx.engine
            .melt(MeltRequest {
                request_id: "req_rot_defer".into(),
                quote_id: mq.quote_id.clone(),
                in_tree_id: 1,
                out_tree_id: active_id,
                anchor_root: mint1.new_root,
                nullifiers: vec![nf1],
                out_commitments: vec![cm_chg],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd,
                stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();

        // While melt is in-flight targeting `active_id`, automatic rotation returns Ok(None)
        // and forced rotation returns Err(Conflict) so change commitment is never stranded!
        assert_eq!(fx.engine.maybe_rotate_active_tree(false).unwrap(), None);
        assert!(matches!(
            fx.engine.maybe_rotate_active_tree(true),
            Err(FedError::Conflict(_))
        ));
        assert_eq!(fx.engine.info().unwrap().trees.active_tree_id, active_id);

        // Confirm the melt: change commitment appends into exact `out_tree_id == active_id`,
        // and deferred age-based rotation now triggers cleanly to `active_id + 1`!
        fx.engine.tick_melt_batch().unwrap();
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(1);
        fx.engine.tick_l1_sync().unwrap();

        let confirmed = fx.engine.get_melt_quote(&mq.quote_id).unwrap();
        assert_eq!(confirmed.state, MeltState::Confirmed);
        assert_eq!(confirmed.change_leaf_indices, vec![0]);

        // Verify change note authenticates in exact `active_id` (now RETIRED with frozen final_root)!
        let path = fx.engine.merkle_path(active_id, 0).unwrap();
        let arr: [Hash32; TREE_DEPTH] = path.siblings.try_into().unwrap();
        assert!(verify_merkle_path(&cm_chg, 0, &arr, &path.anchor_root));
        assert_eq!(
            fx.engine.info().unwrap().trees.active_tree_id,
            active_id + 1
        );
    }

    #[test]
    fn invalidating_batch_finalizes_confirmed_if_original_tx_wins_l1_race() {
        let fx = build_fixture(
            Network::Devnet,
            1,
            1,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.l1_policy.melt_timeout_secs = 600;
            },
        );
        let (note, _, mint_resp) =
            fund_and_mint_note(&fx, 105_000, [0xF5; 32], BEARER_LOCK_HASH, false);
        let nf = note.nullifier().unwrap();
        let rx_hash = [0x94u8; 32];
        let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let bd = compute_melt_bind_digest(
            "req_inv_race",
            &mq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let stmt = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd,
        };
        fx.engine
            .melt(MeltRequest {
                request_id: "req_inv_race".into(),
                quote_id: mq.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![nf],
                out_commitments: vec![],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd,
                stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();

        // Broadcast original melt tx; leave it in mempool and advance clock past melt_timeout_secs!
        fx.engine.tick_melt_batch().unwrap();
        let now = fx.engine.info().unwrap().epoch_timestamp;
        fx.engine
            .set_consensus_timestamp_for_test(now + 700)
            .unwrap();

        // Sync sees timeout while original tx is in mempool -> transitions batch to Invalidating!
        let rep1 = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(rep1.batches_invalidating, 1);

        // Now miners mine the ORIGINAL melt tx from mempool and reach standard_confirmations (2)!
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(1);

        // Sync detects original tx won the race -> finalizes CONFIRMED (NOT stuck forever)!
        let rep2 = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(rep2.batches_confirmed, 1);
        assert_eq!(rep2.batches_refunded, 0);
        assert_eq!(
            fx.engine.get_melt_quote(&mq.quote_id).unwrap().state,
            MeltState::Confirmed
        );
        assert_eq!(
            fx.engine
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf],
                })
                .unwrap()
                .states,
            vec![NullifierState::Spent]
        );
    }

    #[test]
    fn federation_engine_rejects_unsafe_quorums_and_custody_mode_mismatches() {
        let make_guardian_descs = |n: u8| -> Vec<GuardianDescriptor> {
            (0..n)
                .map(|i| {
                    let kp = GuardianBftKeypair::from_seed(i, &[i + 30; 32]);
                    GuardianDescriptor {
                        guardian_id: i,
                        name: format!("g{i}"),
                        url: format!("https://g{i}.devnet.scruple.test"),
                        mldsa65_pk: kp.public_key.to_vec(),
                        cold_master_pk: [i + 40; scruple_cash_core::PK_LEN],
                        hot_master_pk: [i + 60; scruple_cash_core::PK_LEN],
                    }
                })
                .collect()
        };

        // 1. Unsafe quorums (2-of-3, 2-of-4, 3-of-5, 4-of-7, 1-of-5) fail config validation & engine init.
        for (m, n) in [(2u8, 3u8), (2, 4), (3, 5), (4, 7), (1, 5)] {
            let descs = make_guardian_descs(n);
            let cfg =
                FederationConfig::default_for_network(Network::Testnet, m, descs, 1_800_000_000);
            assert!(
                cfg.validate().is_err(),
                "expected FederationConfig::validate to reject unsafe {m}-of-{n}"
            );
        }

        // 2. Mode mismatches fail FederationEngine::new:
        //    - SingleNodeDev with N = 4 (3-of-4) rejected.
        {
            let mut bft_signers = Vec::new();
            let mut descs = Vec::new();
            let mut cold_seeds = Vec::new();
            let mut hot_seeds = Vec::new();
            for i in 0u8..4 {
                let kp = GuardianBftKeypair::from_seed(i, &[i + 10; 32]);
                let cs = [i + 50; 64];
                let hs = [i + 100; 64];
                descs.push(GuardianDescriptor {
                    guardian_id: i,
                    name: format!("g{i}"),
                    url: format!("https://g{i}.test"),
                    mldsa65_pk: kp.public_key.to_vec(),
                    cold_master_pk: derive_multisig_pubkey(&cs, COLD_VAULT_ACCOUNT, 0),
                    hot_master_pk: derive_multisig_pubkey(&hs, crate::vault::HOT_POOL_ACCOUNT, 0),
                });
                bft_signers.push(kp);
                cold_seeds.push(cs);
                hot_seeds.push(hs);
            }
            let mut cfg = FederationConfig::default_for_network(
                Network::Testnet,
                3,
                descs.clone(),
                1_800_000_000,
            );
            cfg.custody_mode = CustodyMode::SingleNodeDev;
            let quorum = GuardianQuorum::new(3, &descs, bft_signers).unwrap();
            let vault = VaultKeyManager::from_seeds_for_setup(
                Network::Testnet,
                3,
                &cold_seeds,
                hot_seeds,
                1,
            )
            .unwrap();
            let res = FederationEngine::new(
                cfg,
                quorum,
                vault,
                FedStorage::in_memory().unwrap(),
                MockScrupleL1Rpc::new(Network::Testnet),
                TestDigestStarkVerifier,
            );
            assert!(res.is_err(), "SingleNodeDev with 3-of-4 must be rejected");
        }

        //    - FederatedXsl2Tiered with N = 1 (1-of-1) rejected.
        {
            let kp = GuardianBftKeypair::from_seed(0, &[10; 32]);
            let cs = [50u8; 64];
            let hs = [100u8; 64];
            let descs = vec![GuardianDescriptor {
                guardian_id: 0,
                name: "g0".into(),
                url: "https://g0.test".into(),
                mldsa65_pk: kp.public_key.to_vec(),
                cold_master_pk: derive_multisig_pubkey(&cs, COLD_VAULT_ACCOUNT, 0),
                hot_master_pk: derive_multisig_pubkey(&hs, crate::vault::HOT_POOL_ACCOUNT, 0),
            }];
            let mut cfg = FederationConfig::default_for_network(
                Network::Devnet,
                1,
                descs.clone(),
                1_800_000_000,
            );
            cfg.custody_mode = CustodyMode::FederatedXsl2Tiered;
            let quorum = GuardianQuorum::new(1, &descs, vec![kp]).unwrap();
            let vault =
                VaultKeyManager::from_seeds_for_setup(Network::Devnet, 1, &[cs], vec![hs], 1)
                    .unwrap();
            let res = FederationEngine::new(
                cfg,
                quorum,
                vault,
                FedStorage::in_memory().unwrap(),
                MockScrupleL1Rpc::new(Network::Devnet),
                TestDigestStarkVerifier,
            );
            assert!(
                res.is_err(),
                "FederatedXsl2Tiered with 1-of-1 must be rejected"
            );
        }

        // 3. Safe quorums (1-of-1 SingleNodeDev, 3-of-4, 4-of-5, 5-of-7 FederatedXsl2Tiered) succeed!
        for (m, n, expected_mode) in [
            (1u8, 1u8, CustodyMode::SingleNodeDev),
            (3, 4, CustodyMode::FederatedXsl2Tiered),
            (4, 5, CustodyMode::FederatedXsl2Tiered),
            (5, 7, CustodyMode::FederatedXsl2Tiered),
        ] {
            let fx = build_fixture(
                Network::Testnet,
                m,
                n,
                FedStorage::in_memory().unwrap(),
                TestDigestStarkVerifier,
                |_| {},
            );
            let info = fx.engine.info().unwrap();
            assert_eq!(info.custody.mode, expected_mode);
            assert_eq!(info.custody.threshold, m);
            assert_eq!(info.custody.guardians_total, n);
        }
    }

    #[test]
    fn deposit_quote_persists_intermediate_confirmations_before_paid() {
        let fx = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |_| {},
        );
        let q = fx
            .engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 50_000,
            })
            .unwrap();
        assert_eq!(q.state, MintQuoteState::Unpaid);
        assert_eq!(q.confirmations, 0);
        assert_eq!(q.required_confirmations, 6);

        let (ver, hash) = parse_bech32m_for_network(&q.address, Network::Testnet).unwrap();

        // 0 confirmations in mempool -> SEEN_MEMPOOL with confirmations == 0.
        let mp_txid = fx
            .rpc
            .inject_mempool_deposit(vec![Output::new(ver, hash, 50_000)], 7);
        fx.engine.tick_l1_sync().unwrap();
        let q0 = fx.engine.get_mint_quote(&q.quote_id).unwrap();
        assert_eq!(q0.state, MintQuoteState::SeenMempool);
        assert_eq!(q0.confirmations, 0);
        assert_eq!(q0.l1_txid, Some(mp_txid));

        // Confirmed in block (1 confirmation) -> SEEN_MEMPOOL with confirmations == 1.
        let (conf_txid, _) = fx
            .rpc
            .credit_confirmed_outputs(vec![Output::new(ver, hash, 50_000)]);
        fx.engine.tick_l1_sync().unwrap();
        let q1 = fx.engine.get_mint_quote(&q.quote_id).unwrap();
        assert_eq!(q1.state, MintQuoteState::SeenMempool);
        assert_eq!(q1.confirmations, 1);
        assert_eq!(q1.l1_txid, Some(conf_txid));

        // 2 more blocks (3 confirmations) -> SEEN_MEMPOOL with confirmations == 3.
        fx.rpc.mine_empty_blocks(2);
        fx.engine.tick_l1_sync().unwrap();
        let q3 = fx.engine.get_mint_quote(&q.quote_id).unwrap();
        assert_eq!(q3.state, MintQuoteState::SeenMempool);
        assert_eq!(q3.confirmations, 3);
        assert_eq!(q3.l1_txid, Some(conf_txid));

        // 3 more blocks (6 confirmations) -> PAID with confirmations == 6 and credited_grains == 50_000.
        fx.rpc.mine_empty_blocks(3);
        fx.engine.tick_l1_sync().unwrap();
        let q6 = fx.engine.get_mint_quote(&q.quote_id).unwrap();
        assert_eq!(q6.state, MintQuoteState::Paid);
        assert_eq!(q6.confirmations, 6);
        assert_eq!(q6.credited_grains, 50_000);
        assert_eq!(q6.l1_txid, Some(conf_txid));
    }

    #[test]
    fn wal_crash_after_broadcast_and_restart_reconciliation() {
        use std::sync::atomic::{AtomicU8, Ordering};
        use std::sync::Arc;

        // Fault-injecting RPC wrapper around `MockScrupleL1Rpc`:
        // mode 0 = normal
        // mode 1 = submit tx to mock node THEN return RPC error (simulating crash after broadcast!)
        // mode 2 = fail BEFORE submitting to mock node (simulating crash before tx reached node!)
        #[derive(Clone)]
        struct FaultRpc {
            inner: MockScrupleL1Rpc,
            submit_mode: Arc<AtomicU8>,
        }
        impl ScrupleL1Rpc for FaultRpc {
            fn info(&self) -> FedResult<crate::rpc_client::ChainInfo> {
                self.inner.info()
            }
            fn utxos(&self, h: &[Hash32]) -> FedResult<Vec<crate::rpc_client::SpendableUtxo>> {
                self.inner.utxos(h)
            }
            fn address_history(
                &self,
                h: &[Hash32],
                m: bool,
                l: usize,
                o: usize,
            ) -> FedResult<Vec<crate::rpc_client::AddressHistoryEntry>> {
                self.inner.address_history(h, m, l, o)
            }
            fn mempool(&self) -> FedResult<crate::rpc_client::MempoolInfo> {
                self.inner.mempool()
            }
            fn get_tx(&self, txid: &Hash32) -> FedResult<Option<crate::rpc_client::TxInfo>> {
                self.inner.get_tx(txid)
            }
            fn dsproofs(&self) -> FedResult<Vec<crate::rpc_client::DsProofEntry>> {
                self.inner.dsproofs()
            }
            fn submit_tx(
                &self,
                tx: &Transaction,
                fast_fluff: bool,
            ) -> FedResult<crate::rpc_client::SubmitTxResult> {
                match self.submit_mode.load(Ordering::SeqCst) {
                    1 => {
                        let _ = self.inner.submit_tx(tx, fast_fluff)?;
                        Err(FedError::Rpc("simulated crash after L1 submit_tx".into()))
                    }
                    2 => Err(FedError::Rpc(
                        "simulated network drop before submit_tx".into(),
                    )),
                    _ => self.inner.submit_tx(tx, fast_fluff),
                }
            }
            fn bump_tx(
                &self,
                bump: &crate::l1_tx::TxBump,
            ) -> FedResult<crate::rpc_client::BumpTxResult> {
                self.inner.bump_tx(bump)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("wal.redb");
        let mock_rpc = MockScrupleL1Rpc::new(Network::Devnet);
        let mode = Arc::new(AtomicU8::new(0));
        let fault_rpc = FaultRpc {
            inner: mock_rpc.clone(),
            submit_mode: mode.clone(),
        };

        let open_engine = |rpc: FaultRpc| {
            let bft_kp = GuardianBftKeypair::from_seed(0, &[10u8; 32]);
            let cold_seed = [50u8; 64];
            let hot_seed = [100u8; 64];
            let descs = vec![GuardianDescriptor {
                guardian_id: 0,
                name: "g0".into(),
                url: "https://g0.devnet.scruple.test".into(),
                mldsa65_pk: bft_kp.public_key.to_vec(),
                cold_master_pk: derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0),
                hot_master_pk: derive_multisig_pubkey(&hot_seed, crate::vault::HOT_POOL_ACCOUNT, 0),
            }];
            let cfg = FederationConfig::default_for_network(
                Network::Devnet,
                1,
                descs.clone(),
                1_800_000_000,
            );
            let quorum = GuardianQuorum::new(1, &descs, vec![bft_kp]).unwrap();
            let vault_keys = VaultKeyManager::from_seeds_for_setup(
                Network::Devnet,
                1,
                &[cold_seed],
                vec![hot_seed],
                4,
            )
            .unwrap();
            FederationEngine::new(
                cfg,
                quorum,
                vault_keys,
                FedStorage::open(&db_path).unwrap(),
                rpc,
                TestDigestStarkVerifier,
            )
            .unwrap()
        };

        let engine = open_engine(fault_rpc.clone());
        let q = engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 200_000,
            })
            .unwrap();
        let (ver, hash) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
        mock_rpc.credit_confirmed_outputs(vec![Output::new(ver, hash, 200_000)]);
        mock_rpc.mine_empty_blocks(2);
        engine.tick_l1_sync().unwrap();

        let note = Note::new_bearer(engine.federation_id(), 0, 200_000, [0x71; 32]).unwrap();
        let mint_resp = engine
            .mint(MintRequest {
                quote_id: q.quote_id,
                tree_id: 0,
                outputs: vec![MintOutputSpec {
                    amount: 200_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: note.note_id(),
                    recovery_hint: None,
                }],
            })
            .unwrap();

        let rx_hash = [0x95; 32];
        let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq = engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let nf = note.nullifier().unwrap();
        let cm_chg = Note::new_bearer(engine.federation_id(), 0, 95_000, [0x72; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd = compute_melt_bind_digest_with_refund(
            "req_wal_1",
            &mq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
            None,
        );
        let stmt = SwapMeltStatement {
            federation_id: engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd,
        };
        engine
            .melt(MeltRequest {
                request_id: "req_wal_1".into(),
                quote_id: mq.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![nf],
                out_commitments: vec![cm_chg],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd,
                stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();

        // Simulate crash AFTER L1 node accepted `submit_tx`!
        mode.store(1, Ordering::SeqCst);
        assert!(engine.tick_melt_batch().is_err());

        // Drop engine (simulating crash) and restart from on-disk redb WAL!
        drop(engine);
        mode.store(0, Ordering::SeqCst);
        let engine2 = open_engine(fault_rpc);
        // Verify batch was durably persisted BEFORE submit_tx with l1_txid recorded!
        let batches = engine2.storage.list_melt_batches().unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].state, MeltBatchState::Broadcasting);

        // First tick_l1_sync discovers the tx in mempool and promotes Broadcasting -> Broadcast!
        engine2.tick_l1_sync().unwrap();
        let batches2 = engine2.storage.list_melt_batches().unwrap();
        assert_eq!(batches2[0].state, MeltBatchState::Broadcast);

        // Mine 2 blocks (Devnet standard_confirmations) -> cleanly CONFIRMED without stranding!
        mock_rpc.mine_mempool_block();
        mock_rpc.mine_empty_blocks(1);
        let rep = engine2.tick_l1_sync().unwrap();
        assert_eq!(rep.batches_confirmed, 1);
        assert_eq!(
            engine2.get_melt_quote(&mq.quote_id).unwrap().state,
            MeltState::Confirmed
        );
    }

    #[test]
    fn cold_refill_reserves_utxos_auto_prunes_sunset_and_resets_fast_confs() {
        let fx = build_fixture(
            Network::Devnet,
            1,
            1,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.hot_signer_policy.hot_pool_cap_grains = 100_000;
                cfg.l1_policy.fast_confirmations = Some(1);
                cfg.l1_policy.fast_mint_max_grains = 100_000;
            },
        );

        // Verify FederationConfig::validate rejects max_mint_grains >= 2^62.
        let mut bad_cfg = fx.engine.config.clone();
        bad_cfg.limits.max_mint_grains = MAX_NOTE_AMOUNT_EXCLUSIVE;
        assert!(bad_cfg.validate().is_err());

        // H8: dsproof pauses fast_confirmations, and reset_fast_confirmations_pause re-enables it!
        let q_ds = fx
            .engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 50_000,
            })
            .unwrap();
        let (ver, hash) = parse_bech32m_for_network(&q_ds.address, Network::Devnet).unwrap();
        let mp_txid = fx
            .rpc
            .inject_mempool_deposit(vec![Output::new(ver, hash, 50_000)], 99);
        fx.rpc.inject_dsproof("0:999999:99", &mp_txid, &[0xEE; 32]);
        fx.engine.tick_l1_sync().unwrap();
        assert_eq!(fx.engine.info().unwrap().l1_policy.fast_confirmations, None);
        fx.rpc.clear_dsproofs();
        fx.engine.reset_fast_confirmations_pause().unwrap();
        assert_eq!(
            fx.engine.info().unwrap().l1_policy.fast_confirmations,
            Some(1)
        );

        // H7: Fund Cold Reserve with 1 UTXO (500_000), export refill -> reserves Cold UTXO so
        // a duplicate export_cold_refill cannot collide on the same Cold UTXO!
        let cold0_addr = fx.engine.info().unwrap().custody.cold_vault_addrs[0].clone();
        let (cold_ver, cold_hash) =
            parse_bech32m_for_network(&cold0_addr, Network::Devnet).unwrap();
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new(cold_ver, cold_hash, 500_000)]);
        fx.rpc.mine_empty_blocks(2);
        fx.engine.tick_l1_sync().unwrap();

        let export1 = fx.engine.export_cold_refill(100_000).unwrap();
        // Second immediate export must fail because the only Cold UTXO is reserved by export1!
        assert!(fx.engine.export_cold_refill(100_000).is_err());

        // Sign & broadcast export1, mine it -> tick_l1_sync marks transfer Confirmed & frees change!
        let (_, mut ptx) = PartialTx::from_xslms_qr(&export1.xslms_qr).unwrap();
        let (pk, sk) = derive_multisig_keypair(&fx.cold_seeds[0], COLD_VAULT_ACCOUNT, 0);
        ptx.add_partial_sig(&pk, &sk).unwrap();
        let tx = ptx.finalize().unwrap();
        fx.rpc.submit_tx(&tx, false).unwrap();
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(1);
        let sync_rep = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(sync_rep.vault_transfers_confirmed, 1);

        // H8: Automatic sunset tree pruning inside tick_l1_sync!
        assert_eq!(fx.engine.maybe_rotate_active_tree(true).unwrap(), Some(1));
        let sunset = fx.engine.info().unwrap().trees.retired_trees[0].sunset_unix;
        fx.engine.set_consensus_timestamp_for_test(sunset).unwrap();
        let prune_rep = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(prune_rep.trees_auto_pruned, 1);
        assert!(matches!(
            fx.engine.merkle_root(0),
            Err(FedError::PrunedTree(0))
        ));
    }

    #[test]
    fn multipayment_deposit_m5_liquidity_gap_m11_rbf_dust_and_cached_swap() {
        let fx = build_fixture(
            Network::Devnet,
            1,
            1,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.rbf_retry_interval_secs = 100;
                cfg.rbf_fee_step_grains = 2_000;
            },
        );

        // 1. Double-paying a single deposit quote sums BOTH confirmed L1 outputs!
        let q = fx
            .engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 50_000,
            })
            .unwrap();
        let (ver, hash) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new(ver, hash, 30_000)]);
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new(ver, hash, 25_000)]);
        fx.rpc.mine_empty_blocks(2);
        fx.engine.tick_l1_sync().unwrap();
        let paid_q = fx.engine.get_mint_quote(&q.quote_id).unwrap();
        assert_eq!(paid_q.state, MintQuoteState::Paid);
        assert_eq!(paid_q.credited_grains, 55_000);

        let secret1 = [0x81; 32];
        let note1 = Note::new_bearer(fx.engine.federation_id(), 0, 55_000, secret1).unwrap();
        let mint_resp = fx
            .engine
            .mint(MintRequest {
                quote_id: q.quote_id,
                tree_id: 0,
                outputs: vec![MintOutputSpec {
                    amount: 55_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: note1.note_id(),
                    recovery_hint: None,
                }],
            })
            .unwrap();

        // 2. Fast idempotency helper `cached_swap_response` skips STARK verification on retry!
        let note2 = Note::new_bearer(fx.engine.federation_id(), 0, 54_999, [0x82; 32]).unwrap();
        let nf1 = note1.nullifier().unwrap();
        let cm2 = note2.commitment().unwrap();
        let bd_swap = compute_swap_bind_digest("req_cached_swap", &[]);
        let stmt_swap = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf1],
            out_commitments: vec![cm2],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 1,
            bind_digest: bd_swap,
        };
        let swap_req = SwapRequest {
            request_id: "req_cached_swap".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf1],
            out_commitments: vec![cm2],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 1,
            bind_digest: bd_swap,
            stark_proof_b64: BASE64_STD
                .encode(TestDigestStarkVerifier::make_test_proof(&stmt_swap)),
            lock_witnesses: vec![],
            recovery_hints: vec![],
        };
        assert_eq!(fx.engine.cached_swap_response(&swap_req).unwrap(), None);
        let swap_resp = fx.engine.swap(swap_req.clone()).unwrap();
        assert_eq!(
            fx.engine.cached_swap_response(&swap_req).unwrap(),
            Some(swap_resp.clone())
        );
        let mut bad_retry = swap_req;
        bad_retry.out_commitments = vec![[0xAA; 32]];
        assert!(matches!(
            fx.engine.cached_swap_response(&bad_retry),
            Err(FedError::Conflict(_))
        ));

        // 3. M11: Melt leaving small change (~6_500 grains) -> RBF bump shrinks change below
        //    DUST_FLOOR -> dust change dropped, change_amount_grains == 0, change_out_index == None,
        //    and subsequent sync ticks stop attempting RBF cleanly!
        let rx_hash = [0x96; 32];
        let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 47_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let nf2 = note2.nullifier().unwrap();
        let cm_chg = Note::new_bearer(fx.engine.federation_id(), 0, 2_999, [0x83; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd_melt = compute_melt_bind_digest_with_refund(
            "req_m11_melt",
            &mq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            47_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
            None,
        );
        let stmt_melt = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: swap_resp.new_root,
            nullifiers: vec![nf2],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 52_000,
            fee: 0,
            bind_digest: bd_melt,
        };
        fx.engine
            .melt(MeltRequest {
                request_id: "req_m11_melt".into(),
                quote_id: mq.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: swap_resp.new_root,
                nullifiers: vec![nf2],
                out_commitments: vec![cm_chg],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd_melt,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&stmt_melt)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();

        fx.engine.tick_melt_batch().unwrap();
        let batches = fx.engine.storage.list_melt_batches().unwrap();
        assert!(batches[0].change_out_index.is_some());
        assert!(batches[0].change_amount_grains >= DUST_FLOOR);

        // Advance time to trigger RBF bump(s) until dust change is dropped -> change_out_index == None.
        let mut ts = fx.engine.info().unwrap().epoch_timestamp;
        for _ in 0..3 {
            ts += 150;
            fx.engine.set_consensus_timestamp_for_test(ts).unwrap();
            fx.engine.tick_l1_sync().unwrap();
        }
        let batches_after = fx.engine.storage.list_melt_batches().unwrap();
        assert_eq!(batches_after[0].change_amount_grains, 0);
        assert_eq!(batches_after[0].change_out_index, None);

        // Next sync tick does NOT attempt another RBF bump (cleanly stops).
        ts += 150;
        fx.engine.set_consensus_timestamp_for_test(ts).unwrap();
        let rep_stop = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(rep_stop.batches_rbf_bumped, 0);

        // 4. M5: Exact fee-gap liquidity test — Hot Pool has `payout + min_tx_fee` (50_500)
        //    but < `payout + actual_multisig_fee` (~50_750) -> transitions cleanly to AwaitingRefill!
        let fx_m5 = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.hot_signer_policy.min_tx_fee_grains = 500;
                cfg.hot_signer_policy.fee_rate_grains_per_byte = 2;
            },
        );
        // Fund Hot Pool with 55_700 grains (3-of-4 multisig tx fee is ~2_000 > min_tx_fee 500).
        let (note_m5, _, mint_m5) =
            fund_and_mint_note(&fx_m5, 55_700, [0x84; 32], BEARER_LOCK_HASH, false);
        let rx_t_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq_m5 = fx_m5
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_t_addr,
                amount_grains: 55_000, // 55_000 + 500 <= 55_700, but 55_000 + ~1900 > 55_700!
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        // Wait: melt_amount is 55_000 + 5_000 = 60_000, so fund 5_000 in Cold so note covers 60_000
        // while Hot Pool holds only 55_700!
        let _ = (note_m5, mint_m5, mq_m5);

        let fx_m5b = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.hot_signer_policy.hot_pool_cap_grains = 55_700;
                cfg.hot_signer_policy.min_tx_fee_grains = 500;
                cfg.hot_signer_policy.fee_rate_grains_per_byte = 2;
            },
        );
        // Deposit 1: 55_700 -> Hot Pool (at cap); Deposit 2: 50_000 -> Cold Vault.
        let (n_hot, _, _) =
            fund_and_mint_note(&fx_m5b, 55_700, [0x85; 32], BEARER_LOCK_HASH, false);
        let (n_cold, _, mint_c) =
            fund_and_mint_note(&fx_m5b, 50_000, [0x86; 32], BEARER_LOCK_HASH, false);
        let rx_t_addr2 =
            format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq_m5b = fx_m5b
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_t_addr2,
                amount_grains: 55_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let nf_h = n_hot.nullifier().unwrap();
        let nf_c = n_cold.nullifier().unwrap();
        let cm_c = Note::new_bearer(fx_m5b.engine.federation_id(), 0, 45_700, [0x87; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd_m5 = compute_melt_bind_digest_with_refund(
            "req_m5_gap",
            &mq_m5b.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            55_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
            None,
        );
        let stmt_m5 = SwapMeltStatement {
            federation_id: fx_m5b.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_c.new_root,
            nullifiers: vec![nf_h, nf_c],
            out_commitments: vec![cm_c],
            in_lock_hashes: vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
            melt_amount: 60_000,
            fee: 0,
            bind_digest: bd_m5,
        };
        fx_m5b
            .engine
            .melt(MeltRequest {
                request_id: "req_m5_gap".into(),
                quote_id: mq_m5b.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_c.new_root,
                nullifiers: vec![nf_h, nf_c],
                out_commitments: vec![cm_c],
                in_lock_hashes: vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd_m5,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&stmt_m5)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();
        // tick_melt_batch must NOT error InsufficientHotLiquidity — cleanly transitions AwaitingRefill!
        let m5_rep = fx_m5b.engine.tick_melt_batch().unwrap();
        assert_eq!(m5_rep.melts_awaiting_refill, 1);
        assert_eq!(
            fx_m5b
                .engine
                .get_melt_quote(&mq_m5b.quote_id)
                .unwrap()
                .state,
            MeltState::AwaitingRefill
        );
    }

    // -----------------------------------------------------------------------
    // v0.2 Distributed Multi-Server 2-Phase BFT Tests
    // -----------------------------------------------------------------------

    fn build_distributed_cluster<V: StarkVerifier + Clone>(
        network: Network,
        threshold: u8,
        n: u8,
        rpc: MockScrupleL1Rpc,
        verifier: V,
        storage_paths: Option<Vec<std::path::PathBuf>>,
    ) -> Vec<FederationEngine<MockScrupleL1Rpc, V>> {
        use crate::vault::{build_single_guardian_setup, generate_local_guardian_keys_from_seeds};

        let mut secrets = Vec::with_capacity(n as usize);
        let mut bundles = Vec::with_capacity(n as usize);
        for i in 0..n {
            let gid = i + 1;
            let mldsa_seed = [0x10u8.wrapping_add(gid); 32];
            let cold_seed = [0x40u8.wrapping_add(gid); 64];
            let hot_seed = [0x80u8.wrapping_add(gid); 64];
            let (_cold, secret, bundle) = generate_local_guardian_keys_from_seeds(
                gid,
                format!("guardian-{gid}"),
                format!("https://g{gid}.scruple.local"),
                format!("https://g{gid}-p2p.scruple.local"),
                8,
                16,
                cold_seed,
                hot_seed,
                mldsa_seed,
            )
            .unwrap();
            secrets.push(secret);
            bundles.push(bundle);
        }

        let mut engines = Vec::with_capacity(n as usize);
        for (idx, secret) in secrets.into_iter().enumerate() {
            let (descriptors, quorum, vault_keys) =
                build_single_guardian_setup(network, threshold, &bundles, &secret).unwrap();
            assert!(quorum.is_distributed_single_key());
            assert_eq!(quorum.local_guardian_id(), Some((idx + 1) as u8));
            assert!(vault_keys.is_single_guardian_mode());
            assert_eq!(vault_keys.local_guardian_id(), Some((idx + 1) as u8));

            let mut cfg = FederationConfig::default_for_network(
                network,
                threshold,
                descriptors,
                1_750_000_000,
            );
            cfg.hot_signer_policy.hot_pool_cap_grains = 10_000_000;
            cfg.hot_signer_policy.hot_hourly_rate_limit_grains = 10_000_000;
            cfg.hot_signer_policy.hot_daily_rate_limit_grains = 50_000_000;

            let store = match &storage_paths {
                Some(paths) => FedStorage::open(&paths[idx]).unwrap(),
                None => FedStorage::in_memory().unwrap(),
            };
            let eng = FederationEngine::new(
                cfg,
                quorum,
                vault_keys,
                store,
                rpc.clone(),
                verifier.clone(),
            )
            .unwrap();
            engines.push(eng);
        }
        engines
    }

    fn run_bft_round<V: StarkVerifier>(
        nodes: &[FederationEngine<MockScrupleL1Rpc, V>],
        online_indices: &[usize],
        view: u64,
        epoch_ts: u64,
        action: BftAction,
    ) -> (BftActionOutcome, CommitQc) {
        let next_seq = nodes[online_indices[0]]
            .bft_replica_state()
            .unwrap()
            .current_epoch_seq
            + 1;
        let leader_gid = nodes[online_indices[0]].expected_leader(next_seq, view);
        let leader_idx = online_indices
            .iter()
            .copied()
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
            .expect("expected leader must be among online_indices for this view");

        let proposal = nodes[leader_idx]
            .build_proposal(view, epoch_ts, action)
            .unwrap();
        let (action_digest, prop_hash) = proposal.digests();

        // Phase 1: Prepare
        let mut prepare_votes = Vec::new();
        for &idx in online_indices {
            prepare_votes.push(nodes[idx].handle_prepare(&proposal).unwrap());
        }
        let prepare_qc = PrepareQc {
            federation_id: proposal.federation_id,
            epoch_seq: proposal.epoch_seq,
            view: proposal.view,
            proposal_hash: prop_hash,
            action_digest,
            votes: prepare_votes,
        };

        // Phase 2: PreCommit (C1 mandatory follower lock)
        let mut pre_commit_votes = Vec::new();
        for &idx in online_indices {
            pre_commit_votes.push(
                nodes[idx]
                    .handle_pre_commit(&proposal, &prepare_qc)
                    .unwrap(),
            );
        }
        let pre_commit_qc = PreCommitQc {
            federation_id: proposal.federation_id,
            epoch_seq: proposal.epoch_seq,
            view: proposal.view,
            proposal_hash: prop_hash,
            action_digest,
            votes: pre_commit_votes,
        };

        // Phase 3: Commit (carrying verified PreCommitQc)
        let mut commit_votes = Vec::new();
        let mut leader_outcome = None;
        for &idx in online_indices {
            let (cv, outcome) = nodes[idx]
                .handle_commit(&proposal, &prepare_qc, &pre_commit_qc)
                .unwrap();
            if idx == leader_idx {
                leader_outcome = Some(outcome);
            }
            commit_votes.push(cv);
        }
        let first_cv = &commit_votes[0];
        let commit_qc = CommitQc {
            federation_id: first_cv.federation_id,
            epoch_seq: first_cv.epoch_seq,
            view: first_cv.view,
            proposal_hash: first_cv.proposal_hash,
            result_epoch_id: first_cv.result_epoch_id,
            result_tree_id: first_cv.result_tree_id,
            result_leaf_count: first_cv.result_leaf_count,
            result_anchor_root: first_cv.result_anchor_root,
            epoch_timestamp: first_cv.epoch_timestamp,
            votes: commit_votes,
        };

        // Finalize CommitQc on all online replicas
        for &idx in online_indices {
            nodes[idx]
                .handle_finalize_commit_qc(proposal.epoch_seq, &commit_qc)
                .unwrap();
        }
        let att_sigs = commit_qc
            .verify_and_extract_attestation_sigs(
                nodes[leader_idx].quorum(),
                &proposal.federation_id,
                proposal.epoch_seq,
                &prop_hash,
                &commit_qc.result_anchor_root,
            )
            .unwrap();
        let mut outcome = leader_outcome.unwrap();
        outcome.set_guardian_sigs(att_sigs);
        (outcome, commit_qc)
    }

    #[test]
    fn distributed_bft_four_node_full_lifecycle_real_stark_and_partial_sqisign() {
        let rpc = MockScrupleL1Rpc::new(Network::Testnet);
        let nodes = build_distributed_cluster(
            Network::Testnet,
            3,
            4,
            rpc.clone(),
            ScrupleCashZkVerifier,
            None,
        );
        let all = [0usize, 1, 2, 3];
        let fed_id = nodes[0].federation_id();
        let ts = nodes[0].info().unwrap().epoch_timestamp;

        // 1. CreateMintQuote via BFT
        let mq_action = nodes[0]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 120_000,
            })
            .unwrap();
        let (out_mq, _) = run_bft_round(&nodes, &all, 0, ts, mq_action);
        let quote = match out_mq {
            BftActionOutcome::MintQuote(q) => q,
            other => panic!("expected MintQuote, got {other:?}"),
        };

        // Fund L1 deposit and mine 6 blocks so all 4 guardians independently observe >= standard_confirmations.
        let (_, addr_hash) = parse_bech32m_for_network(&quote.address, Network::Testnet).unwrap();
        let (dep_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(addr_hash, 120_000)]);
        rpc.mine_empty_blocks(6);

        let obs0 = nodes[0].collect_local_deposit_observations().unwrap();
        let obs1 = nodes[1].collect_local_deposit_observations().unwrap();
        let obs2 = nodes[2].collect_local_deposit_observations().unwrap();
        assert_eq!(obs0.len(), 1);
        assert_eq!(obs0[0].l1_txid, dep_txid);

        // Security check: < M (only 2) deposit observations MUST be rejected during handle_prepare!
        let bad_confirm = BftAction::ConfirmDeposit {
            quote_id: quote.quote_id.clone(),
            l1_txid: dep_txid,
            confirmed_grains: 120_000,
            confirmations: obs0[0].confirmations,
            credited_outpoints: obs0[0].credited_outpoints.clone(),
            observations: vec![obs0[0].clone(), obs1[0].clone()],
        };
        let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
        let bad_leader_gid = nodes[0].expected_leader(next_seq, 0);
        let bad_leader = all
            .iter()
            .copied()
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(bad_leader_gid))
            .unwrap();
        let bad_prop = nodes[bad_leader]
            .build_proposal(0, ts, bad_confirm)
            .unwrap();
        assert!(matches!(
            nodes[(bad_leader + 1) % 4].handle_prepare(&bad_prop),
            Err(FedError::Quorum(_))
        ));

        // 2. ConfirmDeposit with M=3 distinct signed guardian observations
        let (out_conf, _) = run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: quote.quote_id.clone(),
                l1_txid: dep_txid,
                confirmed_grains: 120_000,
                confirmations: obs0[0].confirmations,
                credited_outpoints: obs0[0].credited_outpoints.clone(),
                observations: vec![obs0[0].clone(), obs1[0].clone(), obs2[0].clone()],
            },
        );
        match out_conf {
            BftActionOutcome::MintQuote(q) => assert_eq!(q.state, MintQuoteState::Paid),
            other => panic!("expected MintQuote Paid, got {other:?}"),
        }

        // 3. Mint note (120_000 grains) via BFT
        let secret_in = [0xA1u8; 32];
        let note_in = Note::new_bearer(fed_id, 0, 120_000, secret_in).unwrap();
        let (out_mint, _) = run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Mint {
                req: MintRequest {
                    quote_id: quote.quote_id.clone(),
                    tree_id: 0,
                    outputs: vec![MintOutputSpec {
                        amount: 120_000,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id: note_in.note_id(),
                        recovery_hint: None,
                    }],
                },
            },
        );
        let mint_resp = match out_mint {
            BftActionOutcome::MintResponse(r) => r,
            other => panic!("expected MintResponse, got {other:?}"),
        };
        assert_eq!(mint_resp.leaf_indices, vec![0]);
        assert!(mint_resp.guardian_sigs.len() >= 3);

        // Verify all 4 guardians serve verified M-of-N merkle_root(0)!
        for node in &nodes {
            let mr = node.merkle_root(0).unwrap();
            assert_eq!(mr.anchor_root, mint_resp.new_root);
            assert_eq!(mr.leaf_count, 1);
            assert!(mr.guardian_sigs.len() >= 3);
            let att = EpochAttestation {
                federation_id: fed_id,
                epoch_id: mr.epoch_id,
                epoch_timestamp: mr.epoch_timestamp,
                tree_id: 0,
                leaf_count: mr.leaf_count,
                anchor_root: mr.anchor_root,
            };
            node.quorum()
                .verify_epoch_attestation(&att, &mr.guardian_sigs)
                .unwrap();
        }

        // 4. Swap via BFT with REAL Winterfell FRI STARK proof!
        let path0 = nodes[0].merkle_path(0, 0).unwrap();
        let merkle_path0: [Hash32; TREE_DEPTH] = path0.siblings.try_into().unwrap();
        let secret_swapped = [0xA2u8; 32];
        let note_swapped = Note::new_bearer(fed_id, 0, 119_999, secret_swapped).unwrap();
        let nf_in = note_in.nullifier().unwrap();
        let cm_swapped = note_swapped.commitment().unwrap();
        let swap_bd = compute_swap_bind_digest("req_dist_swap_1", &[]);
        let swap_zk_pub = scruple_cash_zk::SwapMeltPublicInputs {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf_in],
            out_commitments: vec![cm_swapped],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 1,
            bind_digest: swap_bd,
        };
        let swap_zk_wit = scruple_cash_zk::SwapMeltWitness {
            inputs: vec![scruple_cash_zk::InputNoteWitness {
                secret: secret_in,
                amount: 120_000,
                leaf_index: 0,
                merkle_path: merkle_path0,
            }],
            outputs: vec![scruple_cash_zk::OutputNoteWitness {
                out_note_id: note_swapped.note_id(),
                out_amount: 119_999,
                out_lock_hash: BEARER_LOCK_HASH,
            }],
        };
        let swap_proof = scruple_cash_zk::prove_swap_melt(&swap_zk_pub, &swap_zk_wit).unwrap();
        let (out_swap, _) = run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Swap {
                req: SwapRequest {
                    request_id: "req_dist_swap_1".into(),
                    in_tree_id: 0,
                    out_tree_id: 0,
                    anchor_root: mint_resp.new_root,
                    nullifiers: vec![nf_in],
                    out_commitments: vec![cm_swapped],
                    in_lock_hashes: vec![BEARER_LOCK_HASH],
                    fee: 1,
                    bind_digest: swap_bd,
                    stark_proof_b64: BASE64_STD.encode(swap_proof.as_bytes()),
                    lock_witnesses: vec![],
                    recovery_hints: vec![],
                },
            },
        );
        let swap_resp = match out_swap {
            BftActionOutcome::SwapResponse(r) => r,
            other => panic!("expected SwapResponse, got {other:?}"),
        };
        assert_eq!(swap_resp.leaf_indices, vec![1]);

        // 5. CreateMeltQuote + Melt (50_000 payout + 5_000 fee_reserve + 64_999 change) with REAL STARK!
        let rx_hash = [0x99u8; 32];
        let rx_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let melt_q_action = nodes[0]
            .build_create_melt_quote_action(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 50_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let (out_mlq, _) = run_bft_round(&nodes, &all, 0, ts, melt_q_action);
        let melt_quote = match out_mlq {
            BftActionOutcome::MeltQuote(q) => q,
            other => panic!("expected MeltQuote, got {other:?}"),
        };

        let path1 = nodes[0].merkle_path(0, 1).unwrap();
        let merkle_path1: [Hash32; TREE_DEPTH] = path1.siblings.try_into().unwrap();
        let secret_chg = [0xA3u8; 32];
        let note_chg = Note::new_bearer(fed_id, 0, 64_999, secret_chg).unwrap();
        let nf_swapped = note_swapped.nullifier().unwrap();
        let cm_chg = note_chg.commitment().unwrap();
        let melt_bd = compute_melt_bind_digest_with_refund(
            "req_dist_melt_1",
            &melt_quote.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            50_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
            None,
        );
        let melt_zk_pub = scruple_cash_zk::SwapMeltPublicInputs {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: swap_resp.new_root,
            nullifiers: vec![nf_swapped],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 55_000,
            fee: 0,
            bind_digest: melt_bd,
        };
        let melt_zk_wit = scruple_cash_zk::SwapMeltWitness {
            inputs: vec![scruple_cash_zk::InputNoteWitness {
                secret: secret_swapped,
                amount: 119_999,
                leaf_index: 1,
                merkle_path: merkle_path1,
            }],
            outputs: vec![scruple_cash_zk::OutputNoteWitness {
                out_note_id: note_chg.note_id(),
                out_amount: 64_999,
                out_lock_hash: BEARER_LOCK_HASH,
            }],
        };
        let melt_proof = scruple_cash_zk::prove_swap_melt(&melt_zk_pub, &melt_zk_wit).unwrap();
        let (out_melt, _) = run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Melt {
                req: MeltRequest {
                    request_id: "req_dist_melt_1".into(),
                    quote_id: melt_quote.quote_id.clone(),
                    in_tree_id: 0,
                    out_tree_id: 0,
                    anchor_root: swap_resp.new_root,
                    nullifiers: vec![nf_swapped],
                    out_commitments: vec![cm_chg],
                    in_lock_hashes: vec![BEARER_LOCK_HASH],
                    fee: 0,
                    bind_digest: melt_bd,
                    stark_proof_b64: BASE64_STD.encode(melt_proof.as_bytes()),
                    lock_witnesses: vec![],
                    refund_note_id: None,
                    refund_lock_hash: None,
                    refund_recovery_hint: None,
                    recovery_hints: vec![],
                },
            },
        );
        match out_melt {
            BftActionOutcome::MeltResponse(r) => assert_eq!(r.state, MeltState::Pending),
            other => panic!("expected MeltResponse Pending, got {other:?}"),
        }

        // Nullifier MUST be Pending (NOT Spent) and change leaf NOT yet appended!
        for node in &nodes {
            let cs = node
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf_in, nf_swapped],
                })
                .unwrap();
            assert_eq!(
                cs.states,
                vec![NullifierState::Spent, NullifierState::Pending]
            );
            assert_eq!(node.merkle_root(0).unwrap().leaf_count, 2);
        }

        // 6. ProposeMeltBatch -> 3 single-key guardians produce partial SQIsign sigs -> assemble & broadcast!
        for node in &nodes {
            node.sync_vault_utxos_from_l1().unwrap();
        }
        let batch_action = nodes[0]
            .build_melt_batch_proposal_action()
            .unwrap()
            .expect("queued melt must produce ProposeMeltBatch");
        let (out_batch, _) = run_bft_round(&nodes, &all, 0, ts, batch_action);
        let (batch_id, l1_txid) = match out_batch {
            BftActionOutcome::MeltBatchProposed { batch_id, l1_txid } => (batch_id, l1_txid),
            other => panic!("expected MeltBatchProposed, got {other:?}"),
        };

        let psig0 = nodes[0].sign_local_melt_batch(&batch_id).unwrap();
        let psig1 = nodes[1].sign_local_melt_batch(&batch_id).unwrap();
        let psig2 = nodes[2].sign_local_melt_batch(&batch_id).unwrap();

        // < M (2) partial sigs MUST fail assembly!
        assert!(matches!(
            nodes[0].verify_and_assemble_melt_batch(&batch_id, &[psig0.clone(), psig1.clone()]),
            Err(FedError::Quorum(_))
        ));

        // M=3 partial sigs assemble a canonical L1 Transaction accepted by Scruple L1 RPC!
        let (assembled_txid, raw_tx_bytes) = nodes[0]
            .verify_and_assemble_melt_batch(&batch_id, &[psig0, psig1, psig2])
            .unwrap();
        assert_eq!(assembled_txid, l1_txid);
        let signed_tx = Transaction::from_bytes(&raw_tx_bytes).unwrap();
        rpc.submit_tx(&signed_tx, false).unwrap();

        // 7. MarkMeltBroadcast -> mine mempool block + 6 empty blocks -> ConfirmMeltBatch with M=3 TxConfirmObservations!
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::MarkMeltBroadcast {
                batch_id: batch_id.clone(),
                l1_txid,
            },
        );
        rpc.mine_mempool_block();
        rpc.mine_empty_blocks(6);

        let tx_obs0 = nodes[0].collect_local_tx_observations(&[l1_txid]).unwrap();
        let tx_obs1 = nodes[1].collect_local_tx_observations(&[l1_txid]).unwrap();
        let tx_obs2 = nodes[2].collect_local_tx_observations(&[l1_txid]).unwrap();
        assert!(tx_obs0[0].confirmed && tx_obs0[0].confirmations >= 6);

        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::ConfirmMeltBatch {
                batch_id: batch_id.clone(),
                confirmations: tx_obs0[0].confirmations,
                observations: vec![tx_obs0[0].clone(), tx_obs1[0].clone(), tx_obs2[0].clone()],
            },
        );

        // Verify ALL 4 guardians converged bit-for-bit with full M-of-N attestations!
        let root0 = nodes[0].merkle_root(0).unwrap();
        assert_eq!(root0.leaf_count, 3);
        assert!(root0.guardian_sigs.len() >= 3);
        let replica0 = nodes[0].bft_replica_state().unwrap();
        for node in &nodes {
            let mr = node.merkle_root(0).unwrap();
            assert_eq!(mr.anchor_root, root0.anchor_root);
            assert_eq!(mr.leaf_count, 3);
            assert_eq!(mr.epoch_id, root0.epoch_id);
            assert!(mr.guardian_sigs.len() >= 3);
            assert_eq!(
                node.bft_replica_state().unwrap().last_epoch_hash,
                replica0.last_epoch_hash
            );
            let mq_final = node.get_melt_quote(&melt_quote.quote_id).unwrap();
            assert_eq!(mq_final.state, MeltState::Confirmed);
            assert_eq!(mq_final.change_leaf_indices, vec![2]);
            assert!(mq_final.guardian_sigs.len() >= 3);
            let cs = node
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf_in, nf_swapped],
                })
                .unwrap();
            assert_eq!(
                cs.states,
                vec![NullifierState::Spent, NullifierState::Spent]
            );
        }
    }

    #[test]
    fn distributed_bft_byzantine_equivocation_rejected_across_restart() {
        let rpc = MockScrupleL1Rpc::new(Network::Testnet);
        let base_dir = std::env::temp_dir().join(format!(
            "scruple_bft_equiv_{}_{}",
            std::process::id(),
            1_750_000_001u64
        ));
        let _ = std::fs::remove_dir_all(&base_dir);
        std::fs::create_dir_all(&base_dir).unwrap();
        let paths: Vec<std::path::PathBuf> = (1..=4)
            .map(|i| base_dir.join(format!("g{i}.redb")))
            .collect();

        let nodes = build_distributed_cluster(
            Network::Testnet,
            3,
            4,
            rpc.clone(),
            TestDigestStarkVerifier,
            Some(paths.clone()),
        );
        let ts = nodes[0].info().unwrap().epoch_timestamp;
        let leader_gid = nodes[0].expected_leader(1, 0);
        let leader_idx = (0..4)
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
            .unwrap();
        let victim_idx = (leader_idx + 1) % 4;
        let other_idx = (leader_idx + 2) % 4;

        // Byzantine leader crafts TWO conflicting proposals at identical (epoch_seq=1, view=0)!
        let act_a = nodes[leader_idx]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 50_000,
            })
            .unwrap();
        let act_b = nodes[leader_idx]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 99_000,
            })
            .unwrap();
        let prop_a = nodes[leader_idx].build_proposal(0, ts, act_a).unwrap();
        let prop_b = nodes[leader_idx]
            .build_proposal(0, ts, act_b.clone())
            .unwrap();
        assert_ne!(prop_a.digest(), prop_b.digest());

        // Honest replicas vote Prepare on prop_a (persisting BFT_LOCK_TABLE lock to redb!).
        let v_leader = nodes[leader_idx].handle_prepare(&prop_a).unwrap();
        let v_victim = nodes[victim_idx].handle_prepare(&prop_a).unwrap();
        let v_other = nodes[other_idx].handle_prepare(&prop_a).unwrap();

        // Victim MUST immediately reject conflicting prop_b at same (epoch_seq=1, view=0)!
        assert!(matches!(
            nodes[victim_idx].handle_prepare(&prop_b),
            Err(FedError::Quorum(_))
        ));
        // Idempotent retry of prop_a still succeeds.
        assert_eq!(
            nodes[victim_idx]
                .handle_prepare(&prop_a)
                .unwrap()
                .proposal_hash,
            prop_a.digest()
        );

        // Lock victim on PrepareQc(prop_a, view=0) before simulating crash & disk restart!
        let pqc_a = PrepareQc {
            federation_id: prop_a.federation_id,
            epoch_seq: 1,
            view: 0,
            proposal_hash: prop_a.digest(),
            action_digest: prop_a.action_digest(),
            votes: vec![v_leader, v_victim, v_other],
        };
        nodes[victim_idx]
            .lock_on_prepare_qc(&prop_a, &pqc_a)
            .unwrap();

        // Simulate crash + restart of ALL 4 nodes from persisted `redb` files!
        drop(nodes);
        let restarted = build_distributed_cluster(
            Network::Testnet,
            3,
            4,
            rpc.clone(),
            TestDigestStarkVerifier,
            Some(paths),
        );

        // After restart, victim STILL strictly rejects prop_b at view 0!
        assert!(matches!(
            restarted[victim_idx].handle_prepare(&prop_b),
            Err(FedError::Quorum(_))
        ));

        // AND even if a Byzantine view-1 leader proposes conflicting act_b at view=1,
        // PrepareLock safety forces victim to REJECT it!
        let v1_leader_gid = restarted[0].expected_leader(1, 1);
        let v1_leader_idx = (0..4)
            .find(|&i| restarted[i].quorum().local_guardian_id() == Some(v1_leader_gid))
            .unwrap();
        let prop_b_v1 = restarted[v1_leader_idx]
            .build_proposal(1, ts, act_b)
            .unwrap();
        assert!(matches!(
            restarted[victim_idx].handle_prepare(&prop_b_v1),
            Err(FedError::Quorum(_))
        ));

        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn distributed_bft_offline_guardian_catchup_replay() {
        let rpc = MockScrupleL1Rpc::new(Network::Testnet);
        let nodes = build_distributed_cluster(
            Network::Testnet,
            3,
            4,
            rpc.clone(),
            TestDigestStarkVerifier,
            None,
        );
        // Guardian 1 (index 0) is OFFLINE; Guardians 2, 3, 4 (indices 1, 2, 3) form a 3-of-4 quorum!
        let online = [1usize, 2, 3];
        let fed_id = nodes[1].federation_id();
        let mut ts = nodes[1].info().unwrap().epoch_timestamp;

        // Helper picking a view whose expected_leader is online (so offline g1 never blocks tests).
        let pick_online_view = |next_seq: u64| -> u64 {
            for v in 0..4u64 {
                let lgid = nodes[1].expected_leader(next_seq, v);
                if online
                    .iter()
                    .any(|&i| nodes[i].quorum().local_guardian_id() == Some(lgid))
                {
                    return v;
                }
            }
            unreachable!()
        };

        // Epoch 1: CreateMintQuote
        let mq_act = nodes[1]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 90_000,
            })
            .unwrap();
        let (out1, _) = run_bft_round(&nodes, &online, pick_online_view(1), ts, mq_act);
        let quote = match out1 {
            BftActionOutcome::MintQuote(q) => q,
            other => panic!("expected MintQuote, got {other:?}"),
        };

        // Fund L1 & mine 6 blocks
        let (_, addr_hash) = parse_bech32m_for_network(&quote.address, Network::Testnet).unwrap();
        let (dep_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(addr_hash, 90_000)]);
        rpc.mine_empty_blocks(6);
        let obs: Vec<DepositObservation> = online
            .iter()
            .map(|&i| nodes[i].collect_local_deposit_observations().unwrap()[0].clone())
            .collect();

        // Epoch 2: ConfirmDeposit
        run_bft_round(
            &nodes,
            &online,
            pick_online_view(2),
            ts,
            BftAction::ConfirmDeposit {
                quote_id: quote.quote_id.clone(),
                l1_txid: dep_txid,
                confirmed_grains: 90_000,
                confirmations: obs[0].confirmations,
                credited_outpoints: obs[0].credited_outpoints.clone(),
                observations: obs,
            },
        );

        // Epoch 3: Mint
        let secret_in = [0xC1u8; 32];
        let note_in = Note::new_bearer(fed_id, 0, 90_000, secret_in).unwrap();
        let (out3, _) = run_bft_round(
            &nodes,
            &online,
            pick_online_view(3),
            ts,
            BftAction::Mint {
                req: MintRequest {
                    quote_id: quote.quote_id.clone(),
                    tree_id: 0,
                    outputs: vec![MintOutputSpec {
                        amount: 90_000,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id: note_in.note_id(),
                        recovery_hint: None,
                    }],
                },
            },
        );
        let mint_resp = match out3 {
            BftActionOutcome::MintResponse(r) => r,
            other => panic!("expected MintResponse, got {other:?}"),
        };

        // Epoch 4: AdvanceClock (+60s signed by 3 online guardians)
        ts += 60;
        let clock_samples: Vec<(u8, u64, Vec<u8>)> = online
            .iter()
            .map(|&i| nodes[i].sign_local_clock_sample(ts).unwrap())
            .collect();
        run_bft_round(
            &nodes,
            &online,
            pick_online_view(4),
            ts,
            BftAction::AdvanceClock {
                epoch_timestamp: ts,
                samples: clock_samples,
            },
        );

        // Epoch 5: Swap
        let nf_in = note_in.nullifier().unwrap();
        let note_out = Note::new_bearer(fed_id, 0, 89_999, [0xC2u8; 32]).unwrap();
        let cm_out = note_out.commitment().unwrap();
        let bd = compute_swap_bind_digest("req_catchup_swap", &[]);
        let stmt = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf_in],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 1,
            bind_digest: bd,
        };
        run_bft_round(
            &nodes,
            &online,
            pick_online_view(5),
            ts,
            BftAction::Swap {
                req: SwapRequest {
                    request_id: "req_catchup_swap".into(),
                    in_tree_id: 0,
                    out_tree_id: 0,
                    anchor_root: mint_resp.new_root,
                    nullifiers: vec![nf_in],
                    out_commitments: vec![cm_out],
                    in_lock_hashes: vec![BEARER_LOCK_HASH],
                    fee: 1,
                    bind_digest: bd,
                    stark_proof_b64: BASE64_STD
                        .encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                    lock_witnesses: vec![],
                    recovery_hints: vec![],
                },
            },
        );

        // Guardian #1 is still at epoch 0 while Guardians #2-#4 are at epoch 5!
        assert_eq!(nodes[0].bft_replica_state().unwrap().current_epoch_seq, 0);
        let log = nodes[1].bft_log_from(1, 10).unwrap();
        assert_eq!(log.len(), 5);

        // Out-of-order replay (skipping epoch 1) MUST be rejected!
        assert!(matches!(
            nodes[0].replay_committed_entry(&log[1]),
            Err(FedError::Quorum(_))
        ));

        // Replay all 5 committed BFT log entries in order!
        for entry in &log {
            nodes[0].replay_committed_entry(entry).unwrap();
        }
        // Replaying an already-applied entry is cleanly idempotent!
        nodes[0].replay_committed_entry(&log[4]).unwrap();

        // Assert Guardian #1 converged bit-for-bit with Guardian #2!
        let r0 = nodes[0].bft_replica_state().unwrap();
        let r1 = nodes[1].bft_replica_state().unwrap();
        assert_eq!(r0.current_epoch_seq, 5);
        assert_eq!(r0.last_epoch_hash, r1.last_epoch_hash);
        assert_eq!(nodes[0].info().unwrap().epoch_timestamp, ts);

        let mr0 = nodes[0].merkle_root(0).unwrap();
        let mr1 = nodes[1].merkle_root(0).unwrap();
        assert_eq!(mr0.anchor_root, mr1.anchor_root);
        assert_eq!(mr0.leaf_count, 2);
        assert_eq!(mr0.epoch_id, mr1.epoch_id);
        assert!(mr0.guardian_sigs.len() >= 3);
        let cs0 = nodes[0]
            .check_state(CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf_in],
            })
            .unwrap();
        assert_eq!(cs0.states, vec![NullifierState::Spent]);
    }

    #[test]
    fn audit_c1_byzantine_refund_unrelated_txid_rejected_and_anti_zombie_sweep_succeeds() {
        let rpc = MockScrupleL1Rpc::new(Network::Testnet);
        let nodes = build_distributed_cluster(
            Network::Testnet,
            3,
            4,
            rpc.clone(),
            TestDigestStarkVerifier,
            None,
        );
        let all = [0usize, 1, 2, 3];
        let fed_id = nodes[0].federation_id();
        let ts = nodes[0].info().unwrap().epoch_timestamp;

        // 1. Fund 120_000 -> Mint -> Melt 50_000 -> ProposeMeltBatch -> MarkMeltBroadcast.
        let mq_act = nodes[0]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 120_000,
            })
            .unwrap();
        let quote = match run_bft_round(&nodes, &all, 0, ts, mq_act).0 {
            BftActionOutcome::MintQuote(q) => q,
            other => panic!("expected MintQuote, got {other:?}"),
        };
        let (_, addr_hash) = parse_bech32m_for_network(&quote.address, Network::Testnet).unwrap();
        let (dep_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(addr_hash, 120_000)]);
        rpc.mine_empty_blocks(6);

        let dep_obs: Vec<DepositObservation> = [0, 1, 2]
            .iter()
            .map(|&i| nodes[i].collect_local_deposit_observations().unwrap()[0].clone())
            .collect();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: quote.quote_id.clone(),
                l1_txid: dep_txid,
                confirmed_grains: 120_000,
                confirmations: dep_obs[0].confirmations,
                credited_outpoints: dep_obs[0].credited_outpoints.clone(),
                observations: dep_obs,
            },
        );
        let secret_in = [0xD1u8; 32];
        let note_in = Note::new_bearer(fed_id, 0, 120_000, secret_in).unwrap();
        let mint_resp = match run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Mint {
                req: MintRequest {
                    quote_id: quote.quote_id.clone(),
                    tree_id: 0,
                    outputs: vec![MintOutputSpec {
                        amount: 120_000,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id: note_in.note_id(),
                        recovery_hint: None,
                    }],
                },
            },
        )
        .0
        {
            BftActionOutcome::MintResponse(r) => r,
            other => panic!("expected MintResponse, got {other:?}"),
        };

        let rx_hash = [0xD9u8; 32];
        let rx_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let melt_q_act = nodes[0]
            .build_create_melt_quote_action(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 50_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let melt_quote = match run_bft_round(&nodes, &all, 0, ts, melt_q_act).0 {
            BftActionOutcome::MeltQuote(q) => q,
            other => panic!("expected MeltQuote, got {other:?}"),
        };
        let nf_in = note_in.nullifier().unwrap();
        let cm_chg = Note::new_bearer(fed_id, 0, 65_000, [0xD2u8; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd = compute_melt_bind_digest_with_refund(
            "req_c1_melt",
            &melt_quote.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            50_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
            None,
        );
        let stmt = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf_in],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 55_000,
            fee: 0,
            bind_digest: bd,
        };
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Melt {
                req: MeltRequest {
                    request_id: "req_c1_melt".into(),
                    quote_id: melt_quote.quote_id.clone(),
                    in_tree_id: 0,
                    out_tree_id: 0,
                    anchor_root: mint_resp.new_root,
                    nullifiers: vec![nf_in],
                    out_commitments: vec![cm_chg],
                    in_lock_hashes: vec![BEARER_LOCK_HASH],
                    fee: 0,
                    bind_digest: bd,
                    stark_proof_b64: BASE64_STD
                        .encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                    lock_witnesses: vec![],
                    refund_note_id: None,
                    refund_lock_hash: None,
                    refund_recovery_hint: None,
                    recovery_hints: vec![],
                },
            },
        );
        for n in &nodes {
            n.sync_vault_utxos_from_l1().unwrap();
        }
        let batch_act = nodes[0]
            .build_melt_batch_proposal_action()
            .unwrap()
            .unwrap();
        let (batch_id, l1_txid) = match run_bft_round(&nodes, &all, 0, ts, batch_act).0 {
            BftActionOutcome::MeltBatchProposed { batch_id, l1_txid } => (batch_id, l1_txid),
            other => panic!("expected MeltBatchProposed, got {other:?}"),
        };
        assert_eq!(nodes[0].list_active_melt_batches().unwrap().len(), 1);
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::MarkMeltBroadcast {
                batch_id: batch_id.clone(),
                l1_txid,
            },
        );

        // C1 ATTACK 1: Byzantine leader replays valid confirmed TxConfirmObservations of an UNRELATED
        // L1 tx (`dep_txid`) into `RefundMeltBatch` while batch is still `Broadcast`!
        let unrelated_obs: Vec<TxConfirmObservation> = [0, 1, 2]
            .iter()
            .map(|&i| nodes[i].collect_local_tx_observations(&[dep_txid]).unwrap()[0].clone())
            .collect();
        let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
        let leader_gid = nodes[0].expected_leader(next_seq, 0);
        let leader_idx = all
            .iter()
            .copied()
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
            .unwrap();
        let forged_refund = nodes[leader_idx]
            .build_proposal(
                0,
                ts,
                BftAction::RefundMeltBatch {
                    batch_id: batch_id.clone(),
                    invalidation_txid: dep_txid,
                    observations: unrelated_obs.clone(),
                },
            )
            .unwrap();
        assert!(matches!(
            nodes[(leader_idx + 1) % 4].handle_prepare(&forged_refund),
            Err(FedError::PolicyViolation(_))
        ));

        // C1/C3 LEGITIMATE ANTI-ZOMBIE RECOVERY:
        // Advance consensus clock past `melt_timeout_secs` and collect >= M unconfirmed obs for `l1_txid` (C3C).
        let az_ts = ts + nodes[0].config().l1_policy.melt_timeout_secs + 60;
        for n in &nodes {
            n.set_consensus_timestamp_for_test(az_ts).unwrap();
        }
        let unconf_obs: Vec<TxConfirmObservation> = [0, 1, 2]
            .iter()
            .map(|&i| nodes[i].collect_local_tx_observations(&[l1_txid]).unwrap()[0].clone())
            .collect();
        // 1. ProposeAntiZombieSweep spending batch.spent_inputs[0] back to Hot Pool.
        let az_act = nodes[0]
            .build_anti_zombie_proposal_action(&batch_id, unconf_obs)
            .unwrap()
            .expect("must build anti-zombie sweep");
        let inv_txid = match run_bft_round(&nodes, &all, 0, az_ts, az_act).0 {
            BftActionOutcome::AntiZombieSweepProposed {
                invalidation_txid, ..
            } => invalidation_txid,
            other => panic!("expected AntiZombieSweepProposed, got {other:?}"),
        };

        // C1 ATTACK 2: Even now that batch is `Invalidating`, passing WRONG `invalidation_txid`
        // (`dep_txid`) MUST still be rejected!
        let next_seq2 = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
        let l2_gid = nodes[0].expected_leader(next_seq2, 0);
        let l2_idx = all
            .iter()
            .copied()
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(l2_gid))
            .unwrap();
        let wrong_inv_prop = nodes[l2_idx]
            .build_proposal(
                0,
                az_ts,
                BftAction::RefundMeltBatch {
                    batch_id: batch_id.clone(),
                    invalidation_txid: dep_txid,
                    observations: unrelated_obs,
                },
            )
            .unwrap();
        assert!(matches!(
            nodes[(l2_idx + 1) % 4].handle_prepare(&wrong_inv_prop),
            Err(FedError::PolicyViolation(_))
        ));

        // 2. 3 single-key guardians partial-sign the anti-zombie sweep, assemble, broadcast, confirm!
        let ps0 = nodes[0].sign_local_anti_zombie_sweep(&batch_id).unwrap();
        let ps1 = nodes[1].sign_local_anti_zombie_sweep(&batch_id).unwrap();
        let ps2 = nodes[2].sign_local_anti_zombie_sweep(&batch_id).unwrap();
        let (assembled_inv_txid, raw_inv_tx) = nodes[0]
            .verify_and_assemble_anti_zombie_sweep(&batch_id, &[ps0, ps1, ps2])
            .unwrap();
        assert_eq!(assembled_inv_txid, inv_txid);
        let inv_tx = Transaction::from_bytes(&raw_inv_tx).unwrap();
        rpc.submit_tx(&inv_tx, true).unwrap();
        rpc.mine_mempool_block();
        rpc.mine_empty_blocks(6);

        let inv_obs: Vec<TxConfirmObservation> = [0, 1, 2]
            .iter()
            .map(|&i| nodes[i].collect_local_tx_observations(&[inv_txid]).unwrap()[0].clone())
            .collect();
        run_bft_round(
            &nodes,
            &all,
            0,
            az_ts,
            BftAction::RefundMeltBatch {
                batch_id: batch_id.clone(),
                invalidation_txid: inv_txid,
                observations: inv_obs,
            },
        );

        // Verify Path A refund succeeded cleanly across all 4 guardians!
        for n in &nodes {
            assert_eq!(n.list_active_melt_batches().unwrap().len(), 0);
            assert_eq!(
                n.get_melt_quote(&melt_quote.quote_id).unwrap().state,
                MeltState::Refunded
            );
            let cs = n
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf_in],
                })
                .unwrap();
            assert_eq!(cs.states, vec![NullifierState::Unspent]);
        }
    }

    #[test]
    fn audit_c2_prepare_lock_unlocks_same_action_higher_view_and_rejects_conflict() {
        use crate::distributed::verify_view_change_quorum;

        let rpc = MockScrupleL1Rpc::new(Network::Testnet);
        let nodes =
            build_distributed_cluster(Network::Testnet, 3, 4, rpc, TestDigestStarkVerifier, None);
        let all = [0usize, 1, 2, 3];
        let fed_id = nodes[0].federation_id();
        let ts = nodes[0].info().unwrap().epoch_timestamp;

        // View 0 leader proposes act_a -> collects PrepareQc(view=0) -> replicas lock on it!
        let v0_gid = nodes[0].expected_leader(1, 0);
        let v0_idx = all
            .iter()
            .copied()
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(v0_gid))
            .unwrap();
        let act_a = nodes[v0_idx]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 50_000,
            })
            .unwrap();
        let act_b = nodes[v0_idx]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 77_000,
            })
            .unwrap();
        let prop_a_v0 = nodes[v0_idx].build_proposal(0, ts, act_a.clone()).unwrap();
        let (ad_a, env_a_v0) = prop_a_v0.digests();

        let votes: Vec<PrepareVote> = [0, 1, 2]
            .iter()
            .map(|&i| nodes[i].handle_prepare(&prop_a_v0).unwrap())
            .collect();
        let pqc_a = PrepareQc {
            federation_id: fed_id,
            epoch_seq: 1,
            view: 0,
            proposal_hash: env_a_v0,
            action_digest: ad_a,
            votes,
        };
        for &i in &[0usize, 1, 2] {
            nodes[i].lock_on_prepare_qc(&prop_a_v0, &pqc_a).unwrap();
        }

        // Verify ViewChangeMsg quorum rules (bounded view jump + >= M msgs + extracts high_qc).
        let vc_msgs: Vec<ViewChangeMsg> = [0, 1, 2]
            .iter()
            .map(|&i| nodes[i].build_view_change(1).unwrap())
            .collect();
        // Bounded view-jump check rejects u64::MAX / > 16 view bombs!
        assert!(matches!(
            verify_view_change_quorum(nodes[0].quorum(), &fed_id, 1, 0, 100, &vc_msgs),
            Err(FedError::Quorum(_))
        ));
        // Insufficient (< M) view-change messages rejected!
        assert!(matches!(
            verify_view_change_quorum(nodes[0].quorum(), &fed_id, 1, 0, 1, &vc_msgs[..2]),
            Err(FedError::Quorum(_))
        ));
        let high_qc = verify_view_change_quorum(nodes[0].quorum(), &fed_id, 1, 0, 1, &vc_msgs)
            .unwrap()
            .expect("must extract locked high_qc from view-change quorum");
        assert_eq!(high_qc.action_digest, ad_a);
        assert_eq!(high_qc.prepare_qc.view, 0);
        assert_eq!(high_qc.proposal.as_ref().map(|p| &p.action), Some(&act_a));

        // View 1 leader:
        let v1_gid = nodes[0].expected_leader(1, 1);
        let v1_idx = all
            .iter()
            .copied()
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(v1_gid))
            .unwrap();

        // 1. Conflicting action `act_b` at view=1 MUST be rejected by locked replicas!
        let prop_b_v1 = nodes[v1_idx].build_proposal(1, ts, act_b).unwrap();
        assert!(matches!(
            nodes[0].handle_prepare(&prop_b_v1),
            Err(FedError::Quorum(_))
        ));

        // 2. Re-proposing the EXACT SAME `act_a` at view=1 (with `high_qc`) MUST succeed without
        //    deadlocking because `action_digest` is independent of `view` and `proposer_id`!
        let prop_a_v1 = nodes[v1_idx]
            .build_proposal_with_high_qc(1, ts, act_a, Some(high_qc.prepare_qc))
            .unwrap();
        assert_eq!(prop_a_v1.action_digest(), ad_a);
        assert_ne!(prop_a_v1.envelope_digest(), env_a_v0);

        let v1_votes: Vec<PrepareVote> = all
            .iter()
            .map(|&i| nodes[i].handle_prepare(&prop_a_v1).unwrap())
            .collect();
        let pqc_v1 = PrepareQc {
            federation_id: fed_id,
            epoch_seq: 1,
            view: 1,
            proposal_hash: prop_a_v1.envelope_digest(),
            action_digest: ad_a,
            votes: v1_votes,
        };
        let v1_pc_votes: Vec<PreCommitVote> = all
            .iter()
            .map(|&i| nodes[i].handle_pre_commit(&prop_a_v1, &pqc_v1).unwrap())
            .collect();
        let pcqc_v1 = PreCommitQc {
            federation_id: fed_id,
            epoch_seq: 1,
            view: 1,
            proposal_hash: prop_a_v1.envelope_digest(),
            action_digest: ad_a,
            votes: v1_pc_votes,
        };
        for &i in &all {
            let (_cv, outcome) = nodes[i]
                .handle_commit(&prop_a_v1, &pqc_v1, &pcqc_v1)
                .unwrap();
            assert!(matches!(outcome, BftActionOutcome::MintQuote(_)));
        }
    }

    #[test]
    fn audit_c4_clock_sample_cross_epoch_replay_rejected() {
        let rpc = MockScrupleL1Rpc::new(Network::Testnet);
        let nodes =
            build_distributed_cluster(Network::Testnet, 3, 4, rpc, TestDigestStarkVerifier, None);
        let all = [0usize, 1, 2, 3];
        let ts0 = nodes[0].info().unwrap().epoch_timestamp;
        let ts1 = ts0 + 60;

        // Collect 3 clock samples signed for epoch_seq = 1 -> commit succeeds!
        let samples_e1: Vec<(u8, u64, Vec<u8>)> = [0, 1, 2]
            .iter()
            .map(|&i| nodes[i].sign_local_clock_sample(ts1).unwrap())
            .collect();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts1,
            BftAction::AdvanceClock {
                epoch_timestamp: ts1,
                samples: samples_e1.clone(),
            },
        );
        assert_eq!(nodes[0].info().unwrap().epoch_timestamp, ts1);

        // Attempt to replay the SAME `samples_e1` at epoch_seq = 2 -> MUST be rejected!
        let l2_gid = nodes[0].expected_leader(2, 0);
        let l2_idx = all
            .iter()
            .copied()
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(l2_gid))
            .unwrap();
        let replay_prop = nodes[l2_idx]
            .build_proposal(
                0,
                ts1,
                BftAction::AdvanceClock {
                    epoch_timestamp: ts1,
                    samples: samples_e1,
                },
            )
            .unwrap();
        assert!(matches!(
            nodes[(l2_idx + 1) % 4].handle_prepare(&replay_prop),
            Err(FedError::Quorum(_))
        ));
    }

    #[test]
    fn audit_h1_byzantine_melt_batch_excessive_fee_and_duplicate_inputs_rejected() {
        let rpc = MockScrupleL1Rpc::new(Network::Testnet);
        let nodes = build_distributed_cluster(
            Network::Testnet,
            3,
            4,
            rpc.clone(),
            TestDigestStarkVerifier,
            None,
        );
        let all = [0usize, 1, 2, 3];
        let fed_id = nodes[0].federation_id();
        let ts = nodes[0].info().unwrap().epoch_timestamp;

        // Fund 120_000 -> Mint -> Melt 50_000.
        let mq_act = nodes[0]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 120_000,
            })
            .unwrap();
        let quote = match run_bft_round(&nodes, &all, 0, ts, mq_act).0 {
            BftActionOutcome::MintQuote(q) => q,
            other => panic!("expected MintQuote, got {other:?}"),
        };
        let (_, addr_hash) = parse_bech32m_for_network(&quote.address, Network::Testnet).unwrap();
        let (dep_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(addr_hash, 120_000)]);
        rpc.mine_empty_blocks(6);
        let dep_obs: Vec<DepositObservation> = [0, 1, 2]
            .iter()
            .map(|&i| nodes[i].collect_local_deposit_observations().unwrap()[0].clone())
            .collect();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: quote.quote_id.clone(),
                l1_txid: dep_txid,
                confirmed_grains: 120_000,
                confirmations: dep_obs[0].confirmations,
                credited_outpoints: dep_obs[0].credited_outpoints.clone(),
                observations: dep_obs,
            },
        );
        let note_in = Note::new_bearer(fed_id, 0, 120_000, [0xE5u8; 32]).unwrap();
        let mint_resp = match run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Mint {
                req: MintRequest {
                    quote_id: quote.quote_id.clone(),
                    tree_id: 0,
                    outputs: vec![MintOutputSpec {
                        amount: 120_000,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id: note_in.note_id(),
                        recovery_hint: None,
                    }],
                },
            },
        )
        .0
        {
            BftActionOutcome::MintResponse(r) => r,
            other => panic!("expected MintResponse, got {other:?}"),
        };
        let rx_hash = [0xEEu8; 32];
        let rx_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let melt_q_act = nodes[0]
            .build_create_melt_quote_action(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 50_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let melt_quote = match run_bft_round(&nodes, &all, 0, ts, melt_q_act).0 {
            BftActionOutcome::MeltQuote(q) => q,
            other => panic!("expected MeltQuote, got {other:?}"),
        };
        let nf_in = note_in.nullifier().unwrap();
        let cm_chg = Note::new_bearer(fed_id, 0, 65_000, [0xE6u8; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd = compute_melt_bind_digest_with_refund(
            "req_h1_melt",
            &melt_quote.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            50_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
            None,
        );
        let stmt = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf_in],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 55_000,
            fee: 0,
            bind_digest: bd,
        };
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Melt {
                req: MeltRequest {
                    request_id: "req_h1_melt".into(),
                    quote_id: melt_quote.quote_id.clone(),
                    in_tree_id: 0,
                    out_tree_id: 0,
                    anchor_root: mint_resp.new_root,
                    nullifiers: vec![nf_in],
                    out_commitments: vec![cm_chg],
                    in_lock_hashes: vec![BEARER_LOCK_HASH],
                    fee: 0,
                    bind_digest: bd,
                    stark_proof_b64: BASE64_STD
                        .encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                    lock_witnesses: vec![],
                    refund_note_id: None,
                    refund_lock_hash: None,
                    refund_recovery_hint: None,
                    recovery_hints: vec![],
                },
            },
        );
        for n in &nodes {
            n.sync_vault_utxos_from_l1().unwrap();
        }
        let legit = nodes[0]
            .build_melt_batch_proposal_action()
            .unwrap()
            .unwrap();
        let (legit_inputs, legit_outputs) = match legit {
            BftAction::ProposeMeltBatch {
                inputs, outputs, ..
            } => (inputs, outputs),
            other => panic!("expected ProposeMeltBatch, got {other:?}"),
        };

        let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
        let leader_gid = nodes[0].expected_leader(next_seq, 0);
        let leader_idx = all
            .iter()
            .copied()
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
            .unwrap();

        // H1 ATTACK 1: Omit Hot Pool change and burn 70_000 grains as miner fee!
        let burn_outputs = vec![legit_outputs[0].clone()]; // only 50_000 payout, no change!
        let burn_tx = Transaction {
            inputs: vec![legit_inputs[0].outpoint],
            outputs: burn_outputs.clone(),
            auth: Vec::new(),
            coinbase_height: None,
        };
        let burn_prop = nodes[leader_idx]
            .build_proposal(
                0,
                ts,
                BftAction::ProposeMeltBatch {
                    batch_id: "mb_evil_burn".into(),
                    melt_quote_ids: vec![melt_quote.quote_id.clone()],
                    inputs: legit_inputs.clone(),
                    outputs: burn_outputs,
                    fee_grains: 70_000,
                    change_amount_grains: 0,
                    change_out_index: None,
                    unsigned_tx_bytes: burn_tx.to_bytes(),
                    l1_txid: burn_tx.txid(),
                },
            )
            .unwrap();
        assert!(matches!(
            nodes[(leader_idx + 1) % 4].handle_prepare(&burn_prop),
            Err(FedError::PolicyViolation(_))
        ));

        // H1 ATTACK 2: Duplicate input OutPoint!
        let dup_inputs = vec![legit_inputs[0].clone(), legit_inputs[0].clone()];
        let dup_change_out = Output::new_v2(legit_outputs[1].addr_hash, 185_000);
        let dup_outputs = vec![legit_outputs[0].clone(), dup_change_out];
        let dup_tx = Transaction {
            inputs: dup_inputs.iter().map(|i| i.outpoint).collect(),
            outputs: dup_outputs.clone(),
            auth: Vec::new(),
            coinbase_height: None,
        };
        let dup_prop = nodes[leader_idx]
            .build_proposal(
                0,
                ts,
                BftAction::ProposeMeltBatch {
                    batch_id: "mb_evil_dup".into(),
                    melt_quote_ids: vec![melt_quote.quote_id],
                    inputs: dup_inputs,
                    outputs: dup_outputs,
                    fee_grains: 5_000,
                    change_amount_grains: 185_000,
                    change_out_index: Some(1),
                    unsigned_tx_bytes: dup_tx.to_bytes(),
                    l1_txid: dup_tx.txid(),
                },
            )
            .unwrap();
        assert!(matches!(
            nodes[(leader_idx + 1) % 4].handle_prepare(&dup_prop),
            Err(FedError::PolicyViolation(_))
        ));
    }

    #[test]
    fn audit_h4_idempotent_retry_preserves_original_epoch_sigs_and_m5_budget_and_h6_curves() {
        use crate::vault::{generate_local_guardian_keys_from_seeds, transpose_pubkey_batches};

        let rpc = MockScrupleL1Rpc::new(Network::Testnet);
        let nodes = build_distributed_cluster(
            Network::Testnet,
            3,
            4,
            rpc.clone(),
            TestDigestStarkVerifier,
            None,
        );
        let all = [0usize, 1, 2, 3];
        let fed_id = nodes[0].federation_id();
        let ts = nodes[0].info().unwrap().epoch_timestamp;

        // 1. Fund -> Mint -> Swap.
        let mq_act = nodes[0]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 80_000,
            })
            .unwrap();
        let quote = match run_bft_round(&nodes, &all, 0, ts, mq_act).0 {
            BftActionOutcome::MintQuote(q) => q,
            other => panic!("expected MintQuote, got {other:?}"),
        };
        let (_, addr_hash) = parse_bech32m_for_network(&quote.address, Network::Testnet).unwrap();
        let (dep_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(addr_hash, 80_000)]);
        rpc.mine_empty_blocks(6);
        let dep_obs: Vec<DepositObservation> = [0, 1, 2]
            .iter()
            .map(|&i| nodes[i].collect_local_deposit_observations().unwrap()[0].clone())
            .collect();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: quote.quote_id.clone(),
                l1_txid: dep_txid,
                confirmed_grains: 80_000,
                confirmations: dep_obs[0].confirmations,
                credited_outpoints: dep_obs[0].credited_outpoints.clone(),
                observations: dep_obs,
            },
        );
        let note_in = Note::new_bearer(fed_id, 0, 80_000, [0xF1u8; 32]).unwrap();
        let mint_req = MintRequest {
            quote_id: quote.quote_id.clone(),
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 80_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: note_in.note_id(),
                recovery_hint: None,
            }],
        };
        let mint_resp = match run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Mint {
                req: mint_req.clone(),
            },
        )
        .0
        {
            BftActionOutcome::MintResponse(r) => r,
            other => panic!("expected MintResponse, got {other:?}"),
        };
        assert_eq!(
            nodes[0].cached_mint_response(&mint_req).unwrap(),
            Some(mint_resp.clone())
        );

        let nf_in = note_in.nullifier().unwrap();
        let note_out = Note::new_bearer(fed_id, 0, 79_999, [0xF2u8; 32]).unwrap();
        let cm_out = note_out.commitment().unwrap();
        let bd = compute_swap_bind_digest("req_h4_swap", &[]);
        let stmt = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf_in],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 1,
            bind_digest: bd,
        };
        let swap_req = SwapRequest {
            request_id: "req_h4_swap".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf_in],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 1,
            bind_digest: bd,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![],
            recovery_hints: vec![],
        };
        let (swap_out, swap_qc) = run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Swap {
                req: swap_req.clone(),
            },
        );
        let orig_swap_resp = match swap_out {
            BftActionOutcome::SwapResponse(r) => r,
            other => panic!("expected SwapResponse, got {other:?}"),
        };
        let swap_epoch_seq = swap_qc.epoch_seq;

        // H4 CHECK 1: Re-submitting `BftAction::Swap` at a NEW epoch MUST NOT overwrite
        // `cached_swap_response.guardian_sigs` with signatures for the newer epoch_id!
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Swap {
                req: swap_req.clone(),
            },
        );
        let cached_after = nodes[0]
            .cached_swap_response(&swap_req)
            .unwrap()
            .expect("cached swap must remain present");
        assert_eq!(cached_after.epoch_id, orig_swap_resp.epoch_id);
        let att_orig = EpochAttestation {
            federation_id: fed_id,
            epoch_id: cached_after.epoch_id,
            epoch_timestamp: cached_after.epoch_timestamp,
            tree_id: cached_after.out_tree_id,
            leaf_count: 2,
            anchor_root: cached_after.new_root,
        };
        nodes[0]
            .quorum()
            .verify_epoch_attestation(&att_orig, &cached_after.guardian_sigs)
            .expect("cached swap guardian_sigs must STILL verify against original epoch_id!");

        // H4 CHECK 2: Idempotent `handle_commit` retry at the ALREADY-committed `swap_epoch_seq`
        // MUST return the typed `BftActionOutcome::SwapResponse`, NOT `BftActionOutcome::Applied`!
        let swap_log_entry = nodes[0].bft_log_from(swap_epoch_seq, 1).unwrap().remove(0);
        let (_cv, retry_outcome) = nodes[0]
            .handle_commit(
                &swap_log_entry.proposal,
                &swap_log_entry.prepare_qc,
                &swap_log_entry.pre_commit_qc,
            )
            .unwrap();
        assert!(
            matches!(retry_outcome, BftActionOutcome::SwapResponse(r) if r.epoch_id == orig_swap_resp.epoch_id),
            "handle_commit idempotent retry must return typed SwapResponse"
        );

        // M5 CHECK: Byte-budgeted `bft_log_from_budget` caps response byte size & paginates cleanly!
        let full_log = nodes[0].bft_log_from(1, 100).unwrap();
        assert_eq!(full_log.len(), 5);
        let first_entry_bytes = serde_json::to_vec(&full_log[0]).unwrap().len();
        // Set budget just big enough for 1 entry (< 2 entries) -> must return 1 entry per page!
        let page1 = nodes[0]
            .bft_log_from_budget(1, 100, first_entry_bytes + 32)
            .unwrap();
        assert_eq!(page1.len(), 1);
        assert_eq!(page1[0].epoch_seq, 1);
        // Even with a tiny 1-byte budget, always returns >= 1 entry so sync never stalls!
        let min_page = nodes[0].bft_log_from_budget(2, 100, 1).unwrap();
        assert_eq!(min_page.len(), 1);
        assert_eq!(min_page[0].epoch_seq, 2);

        // H6 CHECK: `transpose_pubkey_batches` curve-validates EVERY pre-derived index (not just 0)!
        let mut bundles = Vec::new();
        for gid in 1..=4u8 {
            let (_, _, b) = generate_local_guardian_keys_from_seeds(
                gid,
                format!("g{gid}"),
                format!("https://g{gid}.test"),
                format!("https://g{gid}-p2p.test"),
                4,
                4,
                [gid + 0x20; 64],
                [gid + 0x60; 64],
                [gid + 0xA0; 32],
            )
            .unwrap();
            bundles.push(b);
        }
        // Valid bundles pass:
        assert!(transpose_pubkey_batches(&bundles).is_ok());
        // Corrupt ONLY index 2 of guardian 3's hot_pubkey_batch (both trivial zero curve and
        // non-curve bytes) -> MUST be rejected!
        bundles[2].hot_pubkey_batch[2] = [0u8; scruple_cash_core::PK_LEN];
        assert!(matches!(
            transpose_pubkey_batches(&bundles),
            Err(FedError::InvalidRequest(_))
        ));
        bundles[2].hot_pubkey_batch[2] = [0xFFu8; scruple_cash_core::PK_LEN];
        assert!(matches!(
            transpose_pubkey_batches(&bundles),
            Err(FedError::InvalidRequest(_))
        ));
    }

    #[test]
    fn distributed_bft_mint_quote_tracks_intermediate_confirmations_before_paid() {
        let rpc = MockScrupleL1Rpc::new(Network::Testnet);
        let nodes = build_distributed_cluster(
            Network::Testnet,
            3,
            4,
            rpc.clone(),
            TestDigestStarkVerifier,
            None,
        );
        let all = [0usize, 1, 2, 3];
        let ts = nodes[0].info().unwrap().epoch_timestamp;

        // 1. Create a 1_000_000 grain Testnet mint quote (requires 6 confirmations).
        let mq_act = nodes[0]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 1_000_000,
            })
            .unwrap();
        let quote = match run_bft_round(&nodes, &all, 0, ts, mq_act).0 {
            BftActionOutcome::MintQuote(q) => q,
            other => panic!("expected MintQuote, got {other:?}"),
        };
        assert_eq!(quote.state, MintQuoteState::Unpaid);
        assert_eq!(quote.confirmations, 0);
        assert_eq!(quote.required_confirmations, 6);

        let (_, addr_hash) = parse_bech32m_for_network(&quote.address, Network::Testnet).unwrap();

        // 2. Deposit enters mempool (0 confs): `collect_local_deposit_observations` marks SeenMempool
        //    with `l1_txid` populated (without emitting a premature DepositObservation or setting Paid).
        let mem_txid = rpc.inject_mempool_deposit(vec![Output::new_v2(addr_hash, 1_000_000)], 1);
        for n in &nodes {
            let obs = n.collect_local_deposit_observations().unwrap();
            assert!(obs.is_empty(), "0-conf deposit must not emit ready obs");
            let q = n.get_mint_quote(&quote.quote_id).unwrap();
            assert_eq!(q.state, MintQuoteState::SeenMempool);
            assert_eq!(q.confirmations, 0);
            assert_eq!(q.l1_txid, Some(mem_txid));
            assert_eq!(q.credited_grains, 0);
        }

        // 3. Deposit mines into block (1/6 confirmations), then 3 more blocks (4/6 confirmations):
        //    `sync_vault_utxos_from_l1` (which runs on EVERY guardian every 10s) immediately updates
        //    `confirmations` to 1/6 and then 4/6 on ALL 4 guardians while keeping `state = SeenMempool`
        //    and `credited_grains = 0` until BFT `ConfirmDeposit` commits at 6/6!
        let (dep_txid, _) =
            rpc.credit_confirmed_outputs(vec![Output::new_v2(addr_hash, 1_000_000)]);
        for n in &nodes {
            n.sync_vault_utxos_from_l1().unwrap();
            let q = n.get_mint_quote(&quote.quote_id).unwrap();
            assert_eq!(q.state, MintQuoteState::SeenMempool);
            assert_eq!(q.confirmations, 1);
            assert_eq!(q.required_confirmations, 6);
            assert_eq!(q.l1_txid, Some(dep_txid));
            assert_eq!(q.credited_grains, 0);
        }

        rpc.mine_empty_blocks(3); // now 4/6 confirmations (exact user report!)
        for n in &nodes {
            n.sync_vault_utxos_from_l1().unwrap();
            let q = n.get_mint_quote(&quote.quote_id).unwrap();
            assert_eq!(q.state, MintQuoteState::SeenMempool);
            assert_eq!(q.confirmations, 4);
            assert_eq!(q.required_confirmations, 6);
            assert_eq!(q.l1_txid, Some(dep_txid));
            assert_eq!(q.credited_grains, 0);
            assert!(n.collect_local_deposit_observations().unwrap().is_empty());
        }

        // 4. Mine 2 more blocks (6/6 confirmations): guardians emit signed DepositObservations,
        //    BFT commits `ConfirmDeposit`, and subsequent `sync_vault_utxos_from_l1` preserves `Paid`!
        rpc.mine_empty_blocks(2);
        let obs: Vec<DepositObservation> = [0, 1, 2]
            .iter()
            .map(|&i| nodes[i].collect_local_deposit_observations().unwrap()[0].clone())
            .collect();
        assert_eq!(obs[0].confirmations, 6);
        assert_eq!(obs[0].confirmed_grains, 1_000_000);

        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: quote.quote_id.clone(),
                l1_txid: dep_txid,
                confirmed_grains: 1_000_000,
                confirmations: 6,
                credited_outpoints: obs[0].credited_outpoints.clone(),
                observations: obs,
            },
        );
        for n in &nodes {
            n.sync_vault_utxos_from_l1().unwrap();
            let q = n.get_mint_quote(&quote.quote_id).unwrap();
            assert_eq!(q.state, MintQuoteState::Paid);
            assert_eq!(q.confirmations, 6);
            assert_eq!(q.credited_grains, 1_000_000);
            assert_eq!(q.l1_txid, Some(dep_txid));
        }
    }

    // -----------------------------------------------------------------------
    // Pre-Mainnet Audit Wave 1 Regression Tests (C2, C4, C5, C6, C7, H1, H2, H3, H6)
    // -----------------------------------------------------------------------

    #[test]
    fn wave1_c2_c7_h1_vault_isolation_mint_quote_quorum_sigs_and_cold_hd_exhaustion() {
        let rpc = MockScrupleL1Rpc::new(Network::Testnet);
        let nodes = build_distributed_cluster(
            Network::Testnet,
            3,
            4,
            rpc.clone(),
            TestDigestStarkVerifier,
            None,
        );
        let all = [0usize, 1, 2, 3];
        let ts = nodes[0].info().unwrap().epoch_timestamp;

        // 1. C7 (Distributed): CreateMintQuote collects & persists >= M valid ML-DSA-65 sigs!
        let mq1_act = nodes[0]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 500_000,
            })
            .unwrap();
        let q1_out = match run_bft_round(&nodes, &all, 0, ts, mq1_act).0 {
            BftActionOutcome::MintQuote(q) => q,
            other => panic!("expected MintQuote, got {other:?}"),
        };
        for n in &nodes {
            let persisted = n.get_mint_quote(&q1_out.quote_id).unwrap();
            assert!(
                persisted.guardian_sigs.len() >= 3,
                "C7: distributed CreateMintQuote must persist >= M MintQuote attestation sigs"
            );
            n.verify_mint_quote_sigs(&persisted)
                .expect("C7: persisted MintQuote guardian_sigs must verify");
        }

        // 2. C2 (Attack 2A): Byzantine leader reusing `deposit_index = 1` (or `0`, or jumping to `5`)
        //    MUST be rejected during `handle_prepare`!
        let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
        let leader_gid = nodes[0].expected_leader(next_seq, 0);
        let leader_idx = all
            .iter()
            .copied()
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
            .unwrap();
        let follower_idx = (leader_idx + 1) % 4;
        for bad_idx in [0u32, 1u32, 5u32] {
            let bad_addr = {
                let mut g = nodes[leader_idx].inner.lock().unwrap();
                g.vault_keys
                    .derive_address(VaultTier::HotPayoutPool, bad_idx)
                    .unwrap()
                    .address
            };
            let evil_prop = nodes[leader_idx]
                .build_proposal(
                    0,
                    ts,
                    BftAction::CreateMintQuote {
                        quote_id: format!("mq_evil_{bad_idx}"),
                        deposit_index: bad_idx,
                        amount_grains: 500_000,
                        created_unix: ts,
                        expiry_unix: ts + 3_600,
                        monitor_until_unix: ts + 3_600 + 86_400,
                        is_hot_address: true,
                        address: bad_addr,
                    },
                )
                .unwrap();
            assert!(
                matches!(
                    nodes[follower_idx].handle_prepare(&evil_prop),
                    Err(FedError::PolicyViolation(_))
                ),
                "C2: bad deposit_index={bad_idx} must be rejected"
            );
        }

        // 3. C2 (Attack 2B): Routing melt batch change or anti-zombie sweep to deposit quote address
        //    (Hot index 1 instead of reserved index 0) MUST be rejected!
        let (_, q1_hash) = parse_bech32m_for_network(&q1_out.address, Network::Testnet).unwrap();
        let (dep_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(q1_hash, 500_000)]);
        rpc.mine_empty_blocks(6);
        let obs: Vec<DepositObservation> = [0, 1, 2]
            .iter()
            .map(|&i| nodes[i].collect_local_deposit_observations().unwrap()[0].clone())
            .collect();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: q1_out.quote_id.clone(),
                l1_txid: dep_txid,
                confirmed_grains: 500_000,
                confirmations: obs[0].confirmations,
                credited_outpoints: obs[0].credited_outpoints.clone(),
                observations: obs,
            },
        );
        let fed_id = nodes[0].federation_id();
        let n_in = Note::new_bearer(fed_id, 0, 500_000, [0xA1; 32]).unwrap();
        let mint_resp = match run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Mint {
                req: MintRequest {
                    quote_id: q1_out.quote_id.clone(),
                    tree_id: 0,
                    outputs: vec![MintOutputSpec {
                        amount: 500_000,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id: n_in.note_id(),
                        recovery_hint: None,
                    }],
                },
            },
        )
        .0
        {
            BftActionOutcome::MintResponse(r) => r,
            other => panic!("expected MintResponse, got {other:?}"),
        };
        let rx_hash = [0x99u8; 32];
        let rx_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq_melt_act = nodes[0]
            .build_create_melt_quote_action(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let melt_q = match run_bft_round(&nodes, &all, 0, ts, mq_melt_act).0 {
            BftActionOutcome::MeltQuote(q) => q,
            other => panic!("expected MeltQuote, got {other:?}"),
        };
        let cm_chg = Note::new_bearer(fed_id, 0, 395_000, [0xA2; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd = compute_melt_bind_digest_with_refund(
            "req_c2_melt",
            &melt_q.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
            None,
        );
        let stmt = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![n_in.nullifier().unwrap()],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd,
        };
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Melt {
                req: MeltRequest {
                    request_id: "req_c2_melt".into(),
                    quote_id: melt_q.quote_id.clone(),
                    in_tree_id: 0,
                    out_tree_id: 0,
                    anchor_root: mint_resp.new_root,
                    nullifiers: vec![n_in.nullifier().unwrap()],
                    out_commitments: vec![cm_chg],
                    in_lock_hashes: vec![BEARER_LOCK_HASH],
                    fee: 0,
                    bind_digest: bd,
                    stark_proof_b64: BASE64_STD
                        .encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                    lock_witnesses: vec![],
                    refund_note_id: None,
                    refund_lock_hash: None,
                    refund_recovery_hint: None,
                    recovery_hints: vec![],
                },
            },
        );
        for n in &nodes {
            n.sync_vault_utxos_from_l1().unwrap();
        }
        let legit = nodes[0]
            .build_melt_batch_proposal_action()
            .unwrap()
            .unwrap();
        let (legit_inputs, legit_fee, legit_chg) = match legit {
            BftAction::ProposeMeltBatch {
                inputs,
                fee_grains,
                change_amount_grains,
                ..
            } => (inputs, fee_grains, change_amount_grains),
            other => panic!("expected ProposeMeltBatch, got {other:?}"),
        };
        // Route change to deposit quote 1's address (`q1_hash`, index 1) instead of Hot index 0!
        let mut hijack_outputs = vec![
            Output::new(ADDR_VERSION_SQISIGN_L1, rx_hash, 100_000),
            Output::new_v2(q1_hash, legit_chg),
        ];
        hijack_outputs.sort();
        let chg_idx = hijack_outputs
            .iter()
            .position(|o| o.addr_hash == q1_hash)
            .unwrap() as u32;
        let hijack_tx = Transaction {
            inputs: legit_inputs.iter().map(|i| i.outpoint).collect(),
            outputs: hijack_outputs.clone(),
            auth: Vec::new(),
            coinbase_height: None,
        };
        let seq2 = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
        let l2_gid = nodes[0].expected_leader(seq2, 0);
        let l2_idx = all
            .iter()
            .copied()
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(l2_gid))
            .unwrap();
        let hijack_prop = nodes[l2_idx]
            .build_proposal(
                0,
                ts,
                BftAction::ProposeMeltBatch {
                    batch_id: "mb_hijack".into(),
                    melt_quote_ids: vec![melt_q.quote_id],
                    inputs: legit_inputs,
                    outputs: hijack_outputs,
                    fee_grains: legit_fee,
                    change_amount_grains: legit_chg,
                    change_out_index: Some(chg_idx),
                    unsigned_tx_bytes: hijack_tx.to_bytes(),
                    l1_txid: hijack_tx.txid(),
                },
            )
            .unwrap();
        assert!(
            matches!(
                nodes[(l2_idx + 1) % 4].handle_prepare(&hijack_prop),
                Err(FedError::PolicyViolation(_))
            ),
            "C2: change output directed to deposit quote address (index 1) must be rejected"
        );

        // 4. H1 + C7 (Single-host): Cold HD exhaustion refuses silent Hot spill, active unpaid cap
        //    enforces limit, single-host MintQuote carries >= M sigs, AND Hot index 0 stays usable!
        let fx_h1 = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.hot_signer_policy.hot_pool_cap_grains = 100_000;
                cfg.max_active_unpaid_mint_quotes = 10;
            },
        );
        // Fixture pre-derives 4 cold slots (0, 1, 2, 3) -> indices 1, 2, 3 are valid Cold deposit slots.
        for _ in 0..3 {
            let q = fx_h1
                .engine
                .create_mint_quote(MintQuoteRequest {
                    amount_grains: 200_000, // > hot_pool_cap_grains -> ColdReserve
                })
                .unwrap();
            assert!(q.guardian_sigs.len() >= 3);
            fx_h1.engine.verify_mint_quote_sigs(&q).unwrap();
        }
        // 4th Cold quote MUST fail with PolicyViolation (503) instead of spilling into Hot Pool!
        let err_cold = fx_h1
            .engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 200_000,
            })
            .unwrap_err();
        assert!(matches!(err_cold, FedError::PolicyViolation(_)));
        assert_eq!(err_cold.http_status_hint(), 503);

        // Exhaust Hot deposit slots up to active unpaid cap (3 Cold + 7 Hot = 10 active unpaid).
        for _ in 0..7 {
            let _ = fx_h1
                .engine
                .create_mint_quote(MintQuoteRequest {
                    amount_grains: 50_000,
                })
                .unwrap();
        }
        // 11th unpaid quote hits max_active_unpaid_mint_quotes cap!
        let err_cap = fx_h1
            .engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 50_000,
            })
            .unwrap_err();
        assert!(matches!(err_cap, FedError::PolicyViolation(_)));
    }

    #[test]
    fn wave1_c4_canonical_sorting_distributed_melt_batch_and_multi_input_anti_zombie_sweep() {
        let rpc = MockScrupleL1Rpc::new(Network::Testnet);
        let nodes = build_distributed_cluster(
            Network::Testnet,
            3,
            4,
            rpc.clone(),
            TestDigestStarkVerifier,
            None,
        );
        let all = [0usize, 1, 2, 3];
        let fed_id = nodes[0].federation_id();
        let ts = nodes[0].info().unwrap().epoch_timestamp;

        // 1. Fund Hot Pool with a small UTXO FIRST (lower OutPoint height=1), then a larger UTXO
        //    (height=2) so we can test BOTH 2 unsorted melts AND a multi-input anti-zombie sweep
        //    where the extra UTXO has a LOWER OutPoint than the batch's first input!
        let mq1 = match run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            nodes[0]
                .build_create_mint_quote_action(&MintQuoteRequest {
                    amount_grains: 200_000,
                })
                .unwrap(),
        )
        .0
        {
            BftActionOutcome::MintQuote(q) => q,
            other => panic!("{other:?}"),
        };
        let (_, h1) = parse_bech32m_for_network(&mq1.address, Network::Testnet).unwrap();
        let (dep_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(h1, 200_000)]);
        rpc.mine_empty_blocks(6);
        let obs: Vec<DepositObservation> = [0, 1, 2]
            .iter()
            .map(|&i| nodes[i].collect_local_deposit_observations().unwrap()[0].clone())
            .collect();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: mq1.quote_id.clone(),
                l1_txid: dep_txid,
                confirmed_grains: 200_000,
                confirmations: obs[0].confirmations,
                credited_outpoints: obs[0].credited_outpoints.clone(),
                observations: obs,
            },
        );
        let n1 = Note::new_bearer(fed_id, 0, 100_000, [0xC1; 32]).unwrap();
        let n2 = Note::new_bearer(fed_id, 0, 100_000, [0xC2; 32]).unwrap();
        let mint_resp = match run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Mint {
                req: MintRequest {
                    quote_id: mq1.quote_id,
                    tree_id: 0,
                    outputs: vec![
                        MintOutputSpec {
                            amount: 100_000,
                            lock_hash: BEARER_LOCK_HASH,
                            note_id: n1.note_id(),
                            recovery_hint: None,
                        },
                        MintOutputSpec {
                            amount: 100_000,
                            lock_hash: BEARER_LOCK_HASH,
                            note_id: n2.note_id(),
                            recovery_hint: None,
                        },
                    ],
                },
            },
        )
        .0
        {
            BftActionOutcome::MintResponse(r) => r,
            other => panic!("{other:?}"),
        };

        // 2. Create 2 melts in deliberately REVERSE addr_hash order: [0xFF; 32] then [0x01; 32]!
        let rx_hi = [0xFFu8; 32];
        let rx_lo = [0x01u8; 32];
        let melt_q1 = match run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            nodes[0]
                .build_create_melt_quote_action(MeltQuoteRequest {
                    address: format_address_bech32m(
                        Network::Testnet,
                        ADDR_VERSION_SQISIGN_L1,
                        &rx_hi,
                    ),
                    amount_grains: 30_000,
                    speed: MeltSpeed::Batched,
                })
                .unwrap(),
        )
        .0
        {
            BftActionOutcome::MeltQuote(q) => q,
            other => panic!("{other:?}"),
        };
        let melt_q2 = match run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            nodes[0]
                .build_create_melt_quote_action(MeltQuoteRequest {
                    address: format_address_bech32m(
                        Network::Testnet,
                        ADDR_VERSION_SQISIGN_L1,
                        &rx_lo,
                    ),
                    amount_grains: 40_000,
                    speed: MeltSpeed::Batched,
                })
                .unwrap(),
        )
        .0
        {
            BftActionOutcome::MeltQuote(q) => q,
            other => panic!("{other:?}"),
        };

        for (idx, (note, mq, rx, seed)) in
            [(n1, melt_q1, rx_hi, 0xD1u8), (n2, melt_q2, rx_lo, 0xD2u8)]
                .into_iter()
                .enumerate()
        {
            let chg_amt = 100_000 - (mq.amount_grains + mq.fee_reserve_grains);
            let cm_chg = Note::new_bearer(fed_id, 0, chg_amt, [seed; 32])
                .unwrap()
                .commitment()
                .unwrap();
            let req_id = format!("req_c4_{idx}");
            let bd = compute_melt_bind_digest_with_refund(
                &req_id,
                &mq.quote_id,
                ADDR_VERSION_SQISIGN_L1,
                &rx,
                mq.amount_grains,
                &[0u8; 32],
                &BEARER_LOCK_HASH,
                &[],
                None,
            );
            let stmt = SwapMeltStatement {
                federation_id: fed_id,
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![note.nullifier().unwrap()],
                out_commitments: vec![cm_chg],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                melt_amount: mq.amount_grains + mq.fee_reserve_grains,
                fee: 0,
                bind_digest: bd,
            };
            run_bft_round(
                &nodes,
                &all,
                0,
                ts,
                BftAction::Melt {
                    req: MeltRequest {
                        request_id: req_id,
                        quote_id: mq.quote_id,
                        in_tree_id: 0,
                        out_tree_id: 0,
                        anchor_root: mint_resp.new_root,
                        nullifiers: vec![note.nullifier().unwrap()],
                        out_commitments: vec![cm_chg],
                        in_lock_hashes: vec![BEARER_LOCK_HASH],
                        fee: 0,
                        bind_digest: bd,
                        stark_proof_b64: BASE64_STD
                            .encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                        lock_witnesses: vec![],
                        refund_note_id: None,
                        refund_lock_hash: None,
                        refund_recovery_hint: None,
                        recovery_hints: vec![],
                    },
                },
            );
        }

        for n in &nodes {
            n.sync_vault_utxos_from_l1().unwrap();
        }
        let batch_act = nodes[0]
            .build_melt_batch_proposal_action()
            .unwrap()
            .expect("batch proposal must succeed");
        let batch_id = match run_bft_round(&nodes, &all, 0, ts, batch_act).0 {
            BftActionOutcome::MeltBatchProposed { batch_id, .. } => batch_id,
            other => panic!("{other:?}"),
        };
        let p0 = nodes[0].sign_local_melt_batch(&batch_id).unwrap();
        let p1 = nodes[1].sign_local_melt_batch(&batch_id).unwrap();
        let p2 = nodes[2].sign_local_melt_batch(&batch_id).unwrap();
        let (_, raw_tx) = nodes[0]
            .verify_and_assemble_melt_batch(&batch_id, &[p0, p1, p2])
            .unwrap();
        let signed_tx = Transaction::from_bytes(&raw_tx).unwrap();
        assert!(signed_tx.inputs.windows(2).all(|w| w[0] < w[1]));
        assert!(signed_tx.outputs.windows(2).all(|w| w[0] <= w[1]));
        // Must pass Scruple L1 canonical tx validation cleanly!
        rpc.submit_tx(&signed_tx, false)
            .expect("C4: canonically sorted 2-melt distributed batch must pass submit_tx");

        // 3. C4 multi-input anti-zombie sweep: craft a tiny first input at a HIGHER height than an
        //    extra Hot Pool UTXO so canonical input sort places the extra UTXO at index 0!
        let hot0_hash = {
            let mut g = nodes[0].inner.lock().unwrap();
            g.vault_keys
                .derive_address(VaultTier::HotPayoutPool, 0)
                .unwrap()
                .addr_hash
        };
        // Credit extra UTXO at lower height, then tiny UTXO at higher height.
        let (extra_txid, extra_h) =
            rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0_hash, 50_000)]);
        let (tiny_txid, tiny_h) =
            rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0_hash, 1_000)]);
        assert!(extra_h < tiny_h);
        rpc.mine_empty_blocks(2);
        for n in &nodes {
            n.sync_vault_utxos_from_l1().unwrap();
        }
        let extra_op = OutPoint {
            height: extra_h,
            tx_index: 0,
            out_index: 0,
        };
        let tiny_op = OutPoint {
            height: tiny_h,
            tx_index: 0,
            out_index: 0,
        };
        let tiny_inp = PartialInput {
            outpoint: tiny_op,
            utxo: Utxo {
                txid: tiny_txid,
                output: Output::new_v2(hot0_hash, 1_000),
                is_coinbase: false,
            },
        };
        let _ = extra_txid;
        // Inject a Broadcasting batch whose spent_inputs[0] is tiny_inp (1_000 grains < sweep fee + dust).
        let fake_batch_id = "mb_tiny_az".to_string();
        let fake_batch = StoredMeltBatch {
            batch_id: fake_batch_id.clone(),
            quote_ids: vec![],
            state: MeltBatchState::Broadcast,
            l1_txid: [0x55; 32],
            raw_tx_bytes: vec![],
            spent_inputs: vec![tiny_inp],
            input_derivation_indices: vec![0],
            input_descriptors: vec![],
            change_descriptor: {
                let mut g = nodes[0].inner.lock().unwrap();
                g.vault_keys
                    .derive_address(VaultTier::HotPayoutPool, 0)
                    .unwrap()
                    .descriptor
            },
            change_derivation_index: 0,
            change_amount_grains: 0,
            change_out_index: None,
            fee_grains: 500,
            rbf_count: 0,
            broadcast_epoch_ts: ts,
            last_retry_epoch_ts: ts,
            pending_rbf_txid: None,
            pending_rbf_raw_tx_bytes: None,
            pending_rbf_fee_grains: None,
            pending_rbf_change_amount_grains: None,
            pending_rbf_change_out_index: None,
            invalidation_txid: None,
            invalidation_raw_tx_bytes: None,
            invalidation_reserved_outpoints: vec![],
        };
        for n in &nodes {
            let wtx = n.storage.begin_write().unwrap();
            FedStorage::write_melt_batch_in_wtx(&wtx, &fake_batch).unwrap();
            wtx.commit().unwrap();
        }

        let az_ts = ts + nodes[0].config().l1_policy.melt_timeout_secs + 60;
        for n in &nodes {
            n.set_consensus_timestamp_for_test(az_ts).unwrap();
        }
        let unconf_obs: Vec<TxConfirmObservation> = [0, 1, 2]
            .iter()
            .map(|&i| {
                nodes[i]
                    .collect_local_tx_observations(&[fake_batch.l1_txid])
                    .unwrap()[0]
                    .clone()
            })
            .collect();
        let az_act = nodes[0]
            .build_anti_zombie_proposal_action(&fake_batch_id, unconf_obs)
            .unwrap()
            .expect("multi-input anti-zombie proposal must succeed");
        run_bft_round(&nodes, &all, 0, az_ts, az_act);
        // Verify extra_op (at sorted position 0, NOT tiny_op!) was properly reserved in invalidation_reserved_outpoints!
        let stored_az = nodes[0]
            .storage
            .load_melt_batch(&fake_batch_id)
            .unwrap()
            .unwrap();
        assert_eq!(stored_az.invalidation_reserved_outpoints, vec![extra_op]);

        let az0 = nodes[0]
            .sign_local_anti_zombie_sweep(&fake_batch_id)
            .unwrap();
        let az1 = nodes[1]
            .sign_local_anti_zombie_sweep(&fake_batch_id)
            .unwrap();
        let az2 = nodes[2]
            .sign_local_anti_zombie_sweep(&fake_batch_id)
            .unwrap();
        let (_, az_raw) = nodes[0]
            .verify_and_assemble_anti_zombie_sweep(&fake_batch_id, &[az0, az1, az2])
            .unwrap();
        let az_tx = Transaction::from_bytes(&az_raw).unwrap();
        assert_eq!(az_tx.inputs, vec![extra_op, tiny_op]);
        rpc.submit_tx(&az_tx, true)
            .expect("C4: sorted multi-input anti-zombie sweep must pass submit_tx");
    }

    #[test]
    fn wave1_c5_h2_h3_h6_reorg_reservation_inflight_conservation_fast_cap_and_exact_swap_fee() {
        let fx = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.l1_policy.fast_confirmations = Some(1);
                cfg.l1_policy.fast_mint_max_grains = 10_000;
                cfg.l1_policy.standard_confirmations = 6;
                cfg.fees.swap_fee_grains = 1;
                cfg.hot_signer_policy.hot_pool_cap_grains = 50_000_000;
            },
        );
        let fed_id = fx.engine.federation_id();

        // 1. H3: Small quote (5_000 <= fast_mint_max_grains) overpaid with 500_000 (> 10_000) MUST
        //    NOT credit at 1 confirmation — must wait for standard_confirmations (6)!
        let small_q = fx
            .engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 5_000,
            })
            .unwrap();
        assert_eq!(small_q.required_confirmations, 1);
        let (_, small_hash) =
            parse_bech32m_for_network(&small_q.address, Network::Testnet).unwrap();
        let (_overpay_txid, _) = fx
            .rpc
            .credit_confirmed_outputs(vec![Output::new_v2(small_hash, 500_000)]);
        fx.engine.tick_l1_sync().unwrap();
        let after_1 = fx.engine.get_mint_quote(&small_q.quote_id).unwrap();
        assert_eq!(
            after_1.state,
            MintQuoteState::SeenMempool,
            "H3: overpaid small quote must NOT become Paid at 1 conf"
        );
        assert_eq!(after_1.credited_grains, 0);

        fx.rpc.mine_empty_blocks(5); // now 6 confs >= std_confs
        fx.engine.tick_l1_sync().unwrap();
        let after_6 = fx.engine.get_mint_quote(&small_q.quote_id).unwrap();
        assert_eq!(after_6.state, MintQuoteState::Paid);
        assert_eq!(after_6.credited_grains, 500_000);

        // Mint two 250_000-grain notes from the 500_000-grain deposit.
        let n1 = Note::new_bearer(fed_id, 0, 250_000, [0xB1; 32]).unwrap();
        let n2 = Note::new_bearer(fed_id, 0, 250_000, [0xB2; 32]).unwrap();
        let mint_resp = fx
            .engine
            .mint(MintRequest {
                quote_id: small_q.quote_id,
                tree_id: 0,
                outputs: vec![
                    MintOutputSpec {
                        amount: 250_000,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id: n1.note_id(),
                        recovery_hint: None,
                    },
                    MintOutputSpec {
                        amount: 250_000,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id: n2.note_id(),
                        recovery_hint: None,
                    },
                ],
            })
            .unwrap();

        // 2. H6: Exact swap fee check — overpaid swap fee (100 != 1) MUST be rejected!
        let n_out = Note::new_bearer(fed_id, 0, 249_900, [0xB3; 32]).unwrap();
        let bd_swap = compute_swap_bind_digest("req_h6_overfee", &[]);
        let stmt_swap = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![n1.nullifier().unwrap()],
            out_commitments: vec![n_out.commitment().unwrap()],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 100,
            bind_digest: bd_swap,
        };
        let err_h6 = fx
            .engine
            .swap(SwapRequest {
                request_id: "req_h6_overfee".into(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![n1.nullifier().unwrap()],
                out_commitments: vec![n_out.commitment().unwrap()],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 100,
                bind_digest: bd_swap,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&stmt_swap)),
                lock_witnesses: vec![],
                recovery_hints: vec![],
            })
            .unwrap_err();
        assert!(
            matches!(err_h6, FedError::InvalidRequest(_)),
            "H6: overpaid swap fee must be rejected"
        );

        // 3. H2 + C5: Submit melt 1 (100_000 payout), broadcast batch mb_1, mine to 1/6 confs,
        //    sync UTXOs (mb_1's 500_000 input leaves VAULT_UTXOS_TABLE, Hot change ~398_000 enters).
        //    Submit melt 2 (50_000 payout) while mb_1 is at 1/6 confs -> MUST NOT trip circuit breaker!
        let rx_addr =
            format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &[0x44; 32]);
        let mq1 = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr.clone(),
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let cm_c1 = Note::new_bearer(fed_id, 0, 145_000, [0xB4; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd1 = compute_melt_bind_digest_with_refund(
            "req_h2_m1",
            &mq1.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &[0x44; 32],
            100_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
            None,
        );
        let stmt1 = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![n1.nullifier().unwrap()],
            out_commitments: vec![cm_c1],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd1,
        };
        fx.engine
            .melt(MeltRequest {
                request_id: "req_h2_m1".into(),
                quote_id: mq1.quote_id,
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![n1.nullifier().unwrap()],
                out_commitments: vec![cm_c1],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd1,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&stmt1)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();
        let rep1 = fx.engine.tick_melt_batch().unwrap();
        let mb1_id = rep1.batch_id.expect("mb1 broadcast");
        let mb1_input_op = fx
            .engine
            .storage
            .load_melt_batch(&mb1_id)
            .unwrap()
            .unwrap()
            .spent_inputs[0]
            .outpoint;

        // Mine mb1 into 1 block (< 6 std_confs) and sync UTXOs (mb1_input_op is removed from VAULT_UTXOS_TABLE).
        fx.rpc.mine_mempool_block();
        fx.engine.tick_l1_sync().unwrap();
        assert!(
            !fx.engine
                .storage
                .list_vault_utxos()
                .unwrap()
                .iter()
                .any(|u| u.outpoint == mb1_input_op),
            "spent input should be gone while mb1 is mined at 1 conf"
        );
        // C5 test: 1-block reorg orphans mb1's block -> mb1_input_op reappears in rpc.utxos(),
        // and BOTH sync_vault_utxos_from_l1() and tick_l1_sync() MUST preserve reserved_by_batch = Some(mb1_id)!
        fx.rpc.simulate_reorg(1, 1);
        fx.engine.sync_vault_utxos_from_l1().unwrap();
        let reorg_utxo = fx
            .engine
            .storage
            .list_vault_utxos()
            .unwrap()
            .into_iter()
            .find(|u| u.outpoint == mb1_input_op)
            .expect("C5: orphaned input must reappear in VAULT_UTXOS_TABLE");
        assert_eq!(
            reorg_utxo.reserved_by_batch.as_deref(),
            Some(mb1_id.as_str()),
            "C5: sync_vault_utxos_from_l1 MUST preserve active batch reservation across reorg"
        );

        // Re-broadcast & mine mb1 to 1/6 confs again (via tick_l1_sync retry + 1 mempool block) to verify H2!
        fx.engine.tick_l1_sync().unwrap();
        fx.rpc.mine_mempool_block();
        fx.engine.tick_l1_sync().unwrap();
        let solv = fx.engine.solvency_snapshot().unwrap();
        assert!(
            solv.is_solvent,
            "H2: federation must remain solvent while mb1 is confirming at 1/6 confs"
        );

        // Now submit 2nd melt while mb1 is STILL at 1/6 confs -> must succeed without tripping circuit breaker!
        let mq2 = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 50_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let cm_c2 = Note::new_bearer(fed_id, 0, 195_000, [0xB5; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd2 = compute_melt_bind_digest_with_refund(
            "req_h2_m2",
            &mq2.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &[0x44; 32],
            50_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
            None,
        );
        let stmt2 = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![n2.nullifier().unwrap()],
            out_commitments: vec![cm_c2],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 55_000,
            fee: 0,
            bind_digest: bd2,
        };
        fx.engine
            .melt(MeltRequest {
                request_id: "req_h2_m2".into(),
                quote_id: mq2.quote_id,
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![n2.nullifier().unwrap()],
                out_commitments: vec![cm_c2],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd2,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&stmt2)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();
        let rep2 = fx
            .engine
            .tick_melt_batch()
            .expect("H2: 2nd melt while 1st batch is at 1/6 confs must NOT trip circuit breaker");
        assert!(rep2.batch_id.is_some());
        assert!(
            !fx.engine
                .solvency_snapshot()
                .unwrap()
                .circuit_breaker_tripped
        );
    }

    #[test]
    fn wave1_c6_single_host_swap_and_melt_reject_sunset_pruned_tree_under_lock() {
        use std::sync::{Arc, OnceLock};

        type EngineRef =
            Arc<OnceLock<Arc<FederationEngine<MockScrupleL1Rpc, PruneRacingVerifier>>>>;

        #[derive(Clone)]
        struct PruneRacingVerifier {
            engine_slot: EngineRef,
            trigger_prune: Arc<std::sync::atomic::AtomicBool>,
        }

        impl StarkVerifier for PruneRacingVerifier {
            fn verify_swap_melt(
                &self,
                statement: &SwapMeltStatement,
                proof_bytes: &[u8],
            ) -> FedResult<()> {
                TestDigestStarkVerifier.verify_swap_melt(statement, proof_bytes)?;
                if self
                    .trigger_prune
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    if let Some(eng) = self.engine_slot.get() {
                        // Simulate concurrent `tick_l1_sync()` pruning sunset Tree 0 while
                        // `swap()` / `melt()` is off-lock in STARK verification!
                        let rep = eng.tick_l1_sync().unwrap();
                        assert_eq!(rep.trees_auto_pruned, 1);
                    }
                }
                Ok(())
            }
        }

        let engine_slot: EngineRef = Arc::new(OnceLock::new());
        let trigger_prune = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let verifier = PruneRacingVerifier {
            engine_slot: Arc::clone(&engine_slot),
            trigger_prune: Arc::clone(&trigger_prune),
        };
        let fx = build_fixture(
            Network::Devnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            verifier,
            |cfg| {
                cfg.tree_sunset_secs = 10;
            },
        );
        let engine = Arc::new(fx.engine);
        engine_slot.set(Arc::clone(&engine)).ok().unwrap();
        let fed_id = engine.federation_id();

        // Mint 2 notes on Tree 0, spend note_spent via swap so its nullifier is in SPENT_NULLIFIERS_TABLE.
        let q = engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 200_000,
            })
            .unwrap();
        let (_, qh) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new_v2(qh, 200_000)]);
        fx.rpc.mine_empty_blocks(2);
        engine.tick_l1_sync().unwrap();
        let n_dust = Note::new_bearer(fed_id, 0, 10_000, [0x71; 32]).unwrap();
        let n_spent = Note::new_bearer(fed_id, 0, 190_000, [0x72; 32]).unwrap();
        let mint_resp = engine
            .mint(MintRequest {
                quote_id: q.quote_id,
                tree_id: 0,
                outputs: vec![
                    MintOutputSpec {
                        amount: 10_000,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id: n_dust.note_id(),
                        recovery_hint: None,
                    },
                    MintOutputSpec {
                        amount: 190_000,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id: n_spent.note_id(),
                        recovery_hint: None,
                    },
                ],
            })
            .unwrap();

        // Spend n_spent legitimately on Tree 0 first.
        let n_legit_out = Note::new_bearer(fed_id, 0, 189_999, [0x73; 32]).unwrap();
        let bd_legit = compute_swap_bind_digest("req_c6_legit", &[]);
        let stmt_legit = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![n_spent.nullifier().unwrap()],
            out_commitments: vec![n_legit_out.commitment().unwrap()],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 1,
            bind_digest: bd_legit,
        };
        let swap_resp = engine
            .swap(SwapRequest {
                request_id: "req_c6_legit".into(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![n_spent.nullifier().unwrap()],
                out_commitments: vec![n_legit_out.commitment().unwrap()],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 1,
                bind_digest: bd_legit,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&stmt_legit)),
                lock_witnesses: vec![],
                recovery_hints: vec![],
            })
            .unwrap();

        // Force-rotate Tree 0 -> Retired (Tree 1 is now Active) and advance past sunset_unix!
        assert_eq!(engine.maybe_rotate_active_tree(true).unwrap(), Some(1));
        let ts_now = engine.info().unwrap().epoch_timestamp;
        engine
            .set_consensus_timestamp_for_test(ts_now + 20)
            .unwrap();

        // Arm the TOCTOU prune race: during off-lock STARK verification, Tree 0 gets auto-pruned
        // and its SPENT_NULLIFIERS_TABLE partition is wiped. The attacker tries to double-spend
        // `[n_dust, n_spent]` into active Tree 1!
        trigger_prune.store(true, std::sync::atomic::Ordering::SeqCst);
        let n_steal = Note::new_bearer(fed_id, 1, 199_999, [0x74; 32]).unwrap();
        let bd_attack = compute_swap_bind_digest("req_c6_toctou", &[]);
        let stmt_attack = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 1,
            anchor_root: swap_resp.new_root,
            nullifiers: vec![n_dust.nullifier().unwrap(), n_spent.nullifier().unwrap()],
            out_commitments: vec![n_steal.commitment().unwrap()],
            in_lock_hashes: vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 1,
            bind_digest: bd_attack,
        };
        let res = engine.swap(SwapRequest {
            request_id: "req_c6_toctou".into(),
            in_tree_id: 0,
            out_tree_id: 1,
            anchor_root: swap_resp.new_root,
            nullifiers: vec![n_dust.nullifier().unwrap(), n_spent.nullifier().unwrap()],
            out_commitments: vec![n_steal.commitment().unwrap()],
            in_lock_hashes: vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
            fee: 1,
            bind_digest: bd_attack,
            stark_proof_b64: BASE64_STD
                .encode(TestDigestStarkVerifier::make_test_proof(&stmt_attack)),
            lock_witnesses: vec![],
            recovery_hints: vec![],
        });
        assert!(
            matches!(res, Err(FedError::PrunedTree(0))),
            "C6: single-host swap racing against sunset prune MUST fail with PrunedTree(0), got {res:?}"
        );

        // Also verify single-host `melt()` racing against sunset prune rejects with PrunedTree(0)!
        let engine_slot2: EngineRef = Arc::new(OnceLock::new());
        let trigger_prune2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let verifier2 = PruneRacingVerifier {
            engine_slot: Arc::clone(&engine_slot2),
            trigger_prune: Arc::clone(&trigger_prune2),
        };
        let fx2 = build_fixture(
            Network::Devnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            verifier2,
            |cfg| {
                cfg.tree_sunset_secs = 10;
            },
        );
        let engine2 = Arc::new(fx2.engine);
        engine_slot2.set(Arc::clone(&engine2)).ok().unwrap();
        let fed2 = engine2.federation_id();
        let q2 = engine2
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 200_000,
            })
            .unwrap();
        let (_, qh2) = parse_bech32m_for_network(&q2.address, Network::Devnet).unwrap();
        fx2.rpc
            .credit_confirmed_outputs(vec![Output::new_v2(qh2, 200_000)]);
        fx2.rpc.mine_empty_blocks(2);
        engine2.tick_l1_sync().unwrap();
        let nm = Note::new_bearer(fed2, 0, 200_000, [0x75; 32]).unwrap();
        let mr2 = engine2
            .mint(MintRequest {
                quote_id: q2.quote_id,
                tree_id: 0,
                outputs: vec![MintOutputSpec {
                    amount: 200_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: nm.note_id(),
                    recovery_hint: None,
                }],
            })
            .unwrap();
        assert_eq!(engine2.maybe_rotate_active_tree(true).unwrap(), Some(1));
        let ts2 = engine2.info().unwrap().epoch_timestamp;
        engine2.set_consensus_timestamp_for_test(ts2 + 20).unwrap();
        let rx_m = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x33; 32]);
        let mq_m = engine2
            .create_melt_quote(MeltQuoteRequest {
                address: rx_m,
                amount_grains: 50_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let cm_mchg = Note::new_bearer(fed2, 1, 145_000, [0x76; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd_m = compute_melt_bind_digest_with_refund(
            "req_c6_melt_race",
            &mq_m.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &[0x33; 32],
            50_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
            None,
        );
        let stmt_m = SwapMeltStatement {
            federation_id: fed2,
            in_tree_id: 0,
            out_tree_id: 1,
            anchor_root: mr2.new_root,
            nullifiers: vec![nm.nullifier().unwrap()],
            out_commitments: vec![cm_mchg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 55_000,
            fee: 0,
            bind_digest: bd_m,
        };
        trigger_prune2.store(true, std::sync::atomic::Ordering::SeqCst);
        let melt_res = engine2.melt(MeltRequest {
            request_id: "req_c6_melt_race".into(),
            quote_id: mq_m.quote_id,
            in_tree_id: 0,
            out_tree_id: 1,
            anchor_root: mr2.new_root,
            nullifiers: vec![nm.nullifier().unwrap()],
            out_commitments: vec![cm_mchg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bd_m,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt_m)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        });
        assert!(
            matches!(melt_res, Err(FedError::PrunedTree(0))),
            "C6: single-host melt racing against sunset prune MUST fail with PrunedTree(0), got {melt_res:?}"
        );
    }

    #[test]
    fn wave2_c1_precommit_follower_lock_and_bound_high_qc_action_digest() {
        let rpc = MockScrupleL1Rpc::new(Network::Testnet);
        let nodes =
            build_distributed_cluster(Network::Testnet, 3, 4, rpc, TestDigestStarkVerifier, None);
        let fed_id = nodes[0].federation_id();
        let ts = nodes[0].info().unwrap().epoch_timestamp;

        let v0_gid = nodes[0].expected_leader(1, 0);
        let v0_idx = (0..4)
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(v0_gid))
            .unwrap();
        let follower_idx = (v0_idx + 1) % 4;
        let third_idx = (v0_idx + 2) % 4;

        let act_a = nodes[v0_idx]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 42_000,
            })
            .unwrap();
        let act_b = nodes[v0_idx]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 99_000,
            })
            .unwrap();
        let prop_a = nodes[v0_idx].build_proposal(0, ts, act_a).unwrap();
        let (ad_a, env_a) = prop_a.digests();

        // Phase 1: Prepare -> valid PrepareQc(prop_a)
        let pv0 = nodes[v0_idx].handle_prepare(&prop_a).unwrap();
        let pv1 = nodes[follower_idx].handle_prepare(&prop_a).unwrap();
        let pv2 = nodes[third_idx].handle_prepare(&prop_a).unwrap();
        let pqc_a = PrepareQc {
            federation_id: fed_id,
            epoch_seq: 1,
            view: 0,
            proposal_hash: env_a,
            action_digest: ad_a,
            votes: vec![pv0.clone(), pv1.clone(), pv2.clone()],
        };

        // C1 CHECK 1: Leader attempting handle_commit with empty/missing PreCommitQc MUST fail
        // without mutating `redb` or advancing `current_epoch_seq`!
        let empty_pcqc = PreCommitQc {
            federation_id: fed_id,
            epoch_seq: 1,
            view: 0,
            proposal_hash: env_a,
            action_digest: ad_a,
            votes: vec![],
        };
        assert!(matches!(
            nodes[follower_idx].handle_commit(&prop_a, &pqc_a, &empty_pcqc),
            Err(FedError::Quorum(_))
        ));
        assert_eq!(
            nodes[follower_idx]
                .bft_replica_state()
                .unwrap()
                .current_epoch_seq,
            0,
            "C1: failed handle_commit without PreCommitQc must not advance epoch_seq"
        );

        // C1 CHECK 2: Disguising Phase-1 PrepareVote signatures as Phase-2 PreCommitVotes MUST fail
        // (distinct domain tag `DOMAIN_BFT_PRECOMMIT`)!
        let forged_pcqc = PreCommitQc {
            federation_id: fed_id,
            epoch_seq: 1,
            view: 0,
            proposal_hash: env_a,
            action_digest: ad_a,
            votes: vec![pv0.clone(), pv1.clone(), pv2.clone()]
                .into_iter()
                .map(|v| PreCommitVote {
                    federation_id: v.federation_id,
                    epoch_seq: v.epoch_seq,
                    view: v.view,
                    proposal_hash: v.proposal_hash,
                    action_digest: v.action_digest,
                    voter_id: v.voter_id,
                    sig: v.sig,
                })
                .collect(),
        };
        assert!(matches!(
            nodes[follower_idx].handle_commit(&prop_a, &pqc_a, &forged_pcqc),
            Err(FedError::Quorum(_))
        ));

        // M1C CHECK: Oversized PrepareQc.votes (> N) MUST be rejected!
        let mut oversized_pqc = pqc_a.clone();
        oversized_pqc.votes.push(pv0.clone());
        oversized_pqc.votes.push(pv1.clone());
        assert!(matches!(
            nodes[follower_idx].handle_pre_commit(&prop_a, &oversized_pqc),
            Err(FedError::Quorum(_))
        ));

        // C1 CHECK 3: Tampering `PrepareQc.action_digest` MUST break `PrepareQc::verify()`!
        let mut tampered_pqc = pqc_a.clone();
        tampered_pqc.action_digest[0] ^= 0xFF;
        assert!(matches!(
            tampered_pqc.verify(
                nodes[0].quorum(),
                &fed_id,
                1,
                0,
                &env_a,
                &tampered_pqc.action_digest
            ),
            Err(FedError::Quorum(_))
        ));

        // C1 CHECK 4: Follower calls `handle_pre_commit` -> durably locks `locked_action_digest`
        // in `redb` -> rejects conflicting proposal `prop_b_v1` at `view + 1` (both bare AND
        // carrying mismatched `high_qc = Some(pqc_a)`)!
        let _pcv1 = nodes[follower_idx]
            .handle_pre_commit(&prop_a, &pqc_a)
            .unwrap();
        let locked_state = nodes[follower_idx].bft_replica_state().unwrap();
        assert_eq!(locked_state.locked_action_digest, Some(ad_a));
        assert_eq!(locked_state.locked_view, 0);

        let v1_gid = nodes[0].expected_leader(1, 1);
        let v1_idx = (0..4)
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(v1_gid))
            .unwrap();
        let prop_b_v1 = nodes[v1_idx].build_proposal(1, ts, act_b.clone()).unwrap();
        assert!(
            matches!(
                nodes[follower_idx].handle_prepare(&prop_b_v1),
                Err(FedError::Quorum(_))
            ),
            "C1: follower locked via PreCommit MUST reject conflicting proposal at view+1"
        );
        // Even attaching a genuine `high_qc` (`pqc_a`) with mismatched `action_digest` MUST fail!
        let prop_b_with_wrong_hqc = nodes[v1_idx]
            .build_proposal_with_high_qc(1, ts, act_b, Some(pqc_a))
            .unwrap();
        assert!(
            matches!(
                nodes[follower_idx].handle_prepare(&prop_b_with_wrong_hqc),
                Err(FedError::Quorum(_))
            ),
            "C1: proposal carrying high_qc with mismatched action_digest MUST be rejected"
        );
    }

    #[test]
    fn wave2_c3_governance_certs_fabricated_utxo_and_anti_zombie_guards() {
        let rpc = MockScrupleL1Rpc::new(Network::Testnet);
        let nodes = build_distributed_cluster(
            Network::Testnet,
            3,
            4,
            rpc.clone(),
            TestDigestStarkVerifier,
            None,
        );
        let all = [0usize, 1, 2, 3];
        let fed_id = nodes[0].federation_id();
        let ts = nodes[0].info().unwrap().epoch_timestamp;

        // Helper: find current leader & follower for next epoch
        let leader_and_follower = |nodes: &[FederationEngine<_, _>]| -> (usize, usize) {
            let seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
            let lgid = nodes[0].expected_leader(seq, 0);
            let lidx = (0..4)
                .find(|&i| nodes[i].quorum().local_guardian_id() == Some(lgid))
                .unwrap();
            (lidx, (lidx + 1) % 4)
        };

        // --- C3A/3B: Governance actions require valid >= M GovernanceCert ---
        let (lidx, fidx) = leader_and_follower(&nodes);
        let target_fed = [0x44; 32];
        let deadline = ts + 10_000;

        // 1. Empty / < M GovernanceCert on EnterMigrating & ResetCircuitBreaker MUST fail!
        let empty_mig_cert = GovernanceCert {
            federation_id: fed_id,
            action_kind: GovernanceActionKind::EnterMigrating,
            payload_hash: GovernanceCert::payload_hash_enter_migrating(&target_fed, deadline),
            nonce: 1,
            max_epoch_seq: 100,
            sigs: vec![],
        };
        let bad_mig = nodes[lidx]
            .build_proposal(
                0,
                ts,
                BftAction::EnterMigrating {
                    target_fed_id: target_fed,
                    deadline_unix: deadline,
                    gov_cert: empty_mig_cert,
                },
            )
            .unwrap();
        assert!(matches!(
            nodes[fidx].handle_prepare(&bad_mig),
            Err(FedError::Quorum(_))
        ));

        let bad_rcb_cert = GovernanceCert::sign_with_quorums(
            fed_id,
            GovernanceActionKind::ResetCircuitBreaker,
            GovernanceCert::payload_hash_reset_circuit_breaker(),
            2,
            100,
            &[nodes[0].quorum(), nodes[1].quorum()], // only 2 < 3!
        )
        .unwrap();
        let bad_rcb = nodes[lidx]
            .build_proposal(
                0,
                ts,
                BftAction::ResetCircuitBreaker {
                    gov_cert: bad_rcb_cert,
                },
            )
            .unwrap();
        assert!(matches!(
            nodes[fidx].handle_prepare(&bad_rcb),
            Err(FedError::Quorum(_))
        ));

        // Force RotateTree without GovernanceCert MUST fail!
        let bad_rot = nodes[lidx]
            .build_proposal(
                0,
                ts,
                BftAction::RotateTree {
                    force: true,
                    gov_cert: None,
                },
            )
            .unwrap();
        assert!(matches!(
            nodes[fidx].handle_prepare(&bad_rot),
            Err(FedError::PolicyViolation(_))
        ));

        // Valid 3-of-4 GovernanceCert for ResetCircuitBreaker MUST succeed!
        let valid_rcb_cert = GovernanceCert::sign_with_quorums(
            fed_id,
            GovernanceActionKind::ResetCircuitBreaker,
            GovernanceCert::payload_hash_reset_circuit_breaker(),
            3,
            100,
            &[nodes[0].quorum(), nodes[1].quorum(), nodes[2].quorum()],
        )
        .unwrap();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::ResetCircuitBreaker {
                gov_cert: valid_rcb_cert,
            },
        );

        // --- Setup a real queued melt for C3D (fabricated UTXO) and C3C (anti-zombie guards) ---
        let mq_act = nodes[0]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 200_000,
            })
            .unwrap();
        let mq = match run_bft_round(&nodes, &all, 0, ts, mq_act).0 {
            BftActionOutcome::MintQuote(q) => q,
            other => panic!("expected MintQuote, got {other:?}"),
        };
        let (_, dep_hash) = parse_bech32m_for_network(&mq.address, Network::Testnet).unwrap();
        let (dep_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 200_000)]);
        rpc.mine_empty_blocks(6);
        let dep_obs: Vec<DepositObservation> = [0, 1, 2]
            .iter()
            .map(|&i| {
                nodes[i].sync_vault_utxos_from_l1().unwrap();
                nodes[i]
                    .collect_local_deposit_observations()
                    .unwrap()
                    .into_iter()
                    .find(|o| o.quote_id == mq.quote_id)
                    .unwrap()
            })
            .collect();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: mq.quote_id.clone(),
                l1_txid: dep_txid,
                confirmed_grains: 200_000,
                confirmations: 6,
                credited_outpoints: dep_obs[0].credited_outpoints.clone(),
                observations: dep_obs,
            },
        );
        let secret = [0xC3; 32];
        let note = Note::new_bearer(fed_id, 0, 200_000, secret).unwrap();
        let mint_resp = match run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Mint {
                req: MintRequest {
                    quote_id: mq.quote_id.clone(),
                    tree_id: 0,
                    outputs: vec![MintOutputSpec {
                        amount: 200_000,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id: note.note_id(),
                        recovery_hint: None,
                    }],
                },
            },
        )
        .0
        {
            BftActionOutcome::MintResponse(r) => r,
            other => panic!("expected MintResponse, got {other:?}"),
        };
        let rx_hash = [0x91; 32];
        let rx_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mlq_act = nodes[0]
            .build_create_melt_quote_action(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 50_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let mlq = match run_bft_round(&nodes, &all, 0, ts, mlq_act).0 {
            BftActionOutcome::MeltQuote(q) => q,
            other => panic!("expected MeltQuote, got {other:?}"),
        };
        let nf = note.nullifier().unwrap();
        let cm_chg = Note::new_bearer(fed_id, 0, 145_000, [0xC4; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bind = compute_melt_bind_digest_with_refund(
            "req_c3_melt",
            &mlq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            50_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
            None,
        );
        let proof = TestDigestStarkVerifier::make_test_proof(&SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 55_000,
            fee: 0,
            bind_digest: bind,
        });
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Melt {
                req: MeltRequest {
                    request_id: "req_c3_melt".into(),
                    quote_id: mlq.quote_id.clone(),
                    in_tree_id: 0,
                    out_tree_id: 0,
                    anchor_root: mint_resp.new_root,
                    nullifiers: vec![nf],
                    out_commitments: vec![cm_chg],
                    in_lock_hashes: vec![BEARER_LOCK_HASH],
                    fee: 0,
                    bind_digest: bind,
                    stark_proof_b64: BASE64_STD.encode(proof),
                    lock_witnesses: vec![],
                    refund_note_id: None,
                    refund_lock_hash: None,
                    refund_recovery_hint: None,
                    recovery_hints: vec![],
                },
            },
        );
        for n in &nodes {
            n.sync_vault_utxos_from_l1().unwrap();
        }

        // --- C3D: Fabricated / nonexistent OutPoint in ProposeMeltBatch MUST be rejected! ---
        let hot0_hash = {
            let mut g = nodes[0].inner.lock().unwrap();
            g.vault_keys
                .derive_address(VaultTier::HotPayoutPool, 0)
                .unwrap()
                .addr_hash
        };
        let fake_op = OutPoint {
            height: 999_999,
            tx_index: 7,
            out_index: 0,
        };
        let fake_input = PartialInput {
            outpoint: fake_op,
            utxo: Utxo {
                txid: [0xFE; 32],
                output: Output::new_v2(hot0_hash, 100_000),
                is_coinbase: false,
            },
        };
        let est_fee = crate::vault::estimate_multisig_tx_fee(
            1,
            2,
            3,
            4,
            &nodes[0].config().hot_signer_policy,
        )
        .max(nodes[0].config().hot_signer_policy.min_tx_fee_grains);
        let change_amt = 100_000 - 50_000 - est_fee;
        let mut fake_outs = vec![
            Output::new_v1(rx_hash, 50_000),
            Output::new_v2(hot0_hash, change_amt),
        ];
        fake_outs.sort();
        let chg_idx = fake_outs
            .iter()
            .position(|o| o.addr_hash == hot0_hash && o.amount == change_amt)
            .unwrap() as u32;
        let fake_tx = Transaction {
            inputs: vec![fake_op],
            outputs: fake_outs.clone(),
            auth: vec![],
            coinbase_height: None,
        };
        let (lidx2, fidx2) = leader_and_follower(&nodes);
        let fabricated_prop = nodes[lidx2]
            .build_proposal(
                0,
                ts,
                BftAction::ProposeMeltBatch {
                    batch_id: "mb_fabricated_utxo".into(),
                    melt_quote_ids: vec![mlq.quote_id.clone()],
                    inputs: vec![fake_input],
                    outputs: fake_outs,
                    fee_grains: est_fee,
                    change_amount_grains: change_amt,
                    change_out_index: Some(chg_idx),
                    unsigned_tx_bytes: fake_tx.to_bytes(),
                    l1_txid: fake_tx.txid(),
                },
            )
            .unwrap();
        assert!(
            matches!(
                nodes[fidx2].handle_prepare(&fabricated_prop),
                Err(FedError::PolicyViolation(_))
            ),
            "C3D: ProposeMeltBatch with fabricated OutPoint MUST be rejected!"
        );

        // Now propose a LEGITIMATE melt batch, then test C3C anti-zombie guards!
        let real_batch_act = nodes[0]
            .build_melt_batch_proposal_action()
            .unwrap()
            .expect("must build real melt batch");
        let (batch_id, batch_txid) = match run_bft_round(&nodes, &all, 0, ts, real_batch_act).0 {
            BftActionOutcome::MeltBatchProposed { batch_id, l1_txid } => (batch_id, l1_txid),
            other => panic!("expected MeltBatchProposed, got {other:?}"),
        };
        let unconf_obs: Vec<TxConfirmObservation> = [0, 1, 2]
            .iter()
            .map(|&i| {
                nodes[i]
                    .collect_local_tx_observations(&[batch_txid])
                    .unwrap()[0]
                    .clone()
            })
            .collect();

        // C3C CHECK 1: ProposeAntiZombieSweep BEFORE `melt_timeout_secs` (at `ts`) MUST be rejected!
        let early_az_act = nodes[0]
            .build_anti_zombie_proposal_action(&batch_id, unconf_obs.clone())
            .unwrap()
            .unwrap();
        let (lidx3, fidx3) = leader_and_follower(&nodes);
        let early_az_prop = nodes[lidx3]
            .build_proposal(0, ts, early_az_act.clone())
            .unwrap();
        assert!(
            matches!(
                nodes[fidx3].handle_prepare(&early_az_prop),
                Err(FedError::PolicyViolation(_))
            ),
            "C3C: ProposeAntiZombieSweep before melt_timeout_secs MUST be rejected!"
        );

        // C3C CHECK 2: After timeout, missing unconfirmed quorum (< M obs) MUST be rejected!
        let expired_ts = ts + nodes[0].config().l1_policy.melt_timeout_secs + 60;
        for n in &nodes {
            n.set_consensus_timestamp_for_test(expired_ts).unwrap();
        }
        let no_obs_az = nodes[0]
            .build_anti_zombie_proposal_action(&batch_id, vec![unconf_obs[0].clone()])
            .unwrap()
            .unwrap();
        let no_obs_prop = nodes[lidx3]
            .build_proposal(0, expired_ts, no_obs_az)
            .unwrap();
        assert!(
            matches!(
                nodes[fidx3].handle_prepare(&no_obs_prop),
                Err(FedError::Quorum(_))
            ),
            "C3C: ProposeAntiZombieSweep with < M unconfirmed observations MUST be rejected!"
        );

        // C3C CHECK 3: Extra inputs when first_inp ALREADY covers single_input_est_fee + DUST_FLOOR MUST be rejected!
        let (extra_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0_hash, 50_000)]);
        rpc.mine_empty_blocks(6);
        let _ = extra_txid;
        for n in &nodes {
            n.sync_vault_utxos_from_l1().unwrap();
        }
        let extra_rec = nodes[0]
            .storage
            .list_vault_utxos()
            .unwrap()
            .into_iter()
            .find(|u| u.tier == VaultTier::HotPayoutPool && u.reserved_by_batch.is_none())
            .unwrap();
        if let BftAction::ProposeAntiZombieSweep {
            batch_id: bid,
            mut inputs,
            fee_grains: _,
            unconfirmed_observations,
            ..
        } = early_az_act
        {
            inputs.push(PartialInput {
                outpoint: extra_rec.outpoint,
                utxo: extra_rec.utxo,
            });
            inputs.sort_by_key(|i| i.outpoint);
            let total_in: u64 = inputs.iter().map(|i| i.utxo.output.amount).sum();
            let two_fee = crate::vault::estimate_multisig_tx_fee(
                2,
                1,
                3,
                4,
                &nodes[0].config().hot_signer_policy,
            )
            .max(nodes[0].config().hot_signer_policy.min_tx_fee_grains);
            let outs = vec![Output::new_v2(hot0_hash, total_in - two_fee)];
            let tx2 = Transaction {
                inputs: inputs.iter().map(|i| i.outpoint).collect(),
                outputs: outs.clone(),
                auth: vec![],
                coinbase_height: None,
            };
            let bloated_az = BftAction::ProposeAntiZombieSweep {
                batch_id: bid,
                invalidation_txid: tx2.txid(),
                inputs,
                outputs: outs,
                fee_grains: two_fee,
                unsigned_tx_bytes: tx2.to_bytes(),
                unconfirmed_observations,
            };
            let bloated_prop = nodes[lidx3]
                .build_proposal(0, expired_ts, bloated_az)
                .unwrap();
            assert!(
                matches!(
                    nodes[fidx3].handle_prepare(&bloated_prop),
                    Err(FedError::PolicyViolation(_))
                ),
                "C3C: unnecessary extra inputs in ProposeAntiZombieSweep MUST be rejected!"
            );
        } else {
            panic!("expected ProposeAntiZombieSweep");
        }
    }

    #[test]
    fn pr1_review_fast_conf_reorg_distributed_accounting() {
        use crate::vault::{build_single_guardian_setup, generate_local_guardian_keys_from_seeds};

        let rpc = MockScrupleL1Rpc::new(Network::Testnet);
        let mut secrets = Vec::with_capacity(4);
        let mut bundles = Vec::with_capacity(4);
        for i in 0u8..4 {
            let gid = i + 1;
            let (_cold, secret, bundle) = generate_local_guardian_keys_from_seeds(
                gid,
                format!("guardian-{gid}"),
                format!("https://g{gid}.scruple.local"),
                format!("https://g{gid}-p2p.scruple.local"),
                8,
                16,
                [0x40u8.wrapping_add(gid); 64],
                [0x80u8.wrapping_add(gid); 64],
                [0x10u8.wrapping_add(gid); 32],
            )
            .unwrap();
            secrets.push(secret);
            bundles.push(bundle);
        }
        let nodes: Vec<_> = secrets
            .into_iter()
            .map(|secret| {
                let (descriptors, quorum, vault_keys) =
                    build_single_guardian_setup(Network::Testnet, 3, &bundles, &secret).unwrap();
                let mut cfg = FederationConfig::default_for_network(
                    Network::Testnet,
                    3,
                    descriptors,
                    1_750_000_000,
                );
                cfg.l1_policy.fast_confirmations = Some(2);
                cfg.l1_policy.standard_confirmations = 6;
                cfg.l1_policy.fast_mint_max_grains = 100_000;
                FederationEngine::new(
                    cfg,
                    quorum,
                    vault_keys,
                    FedStorage::in_memory().unwrap(),
                    rpc.clone(),
                    TestDigestStarkVerifier,
                )
                .unwrap()
            })
            .collect();
        let all = [0usize, 1, 2, 3];
        let fed_id = nodes[0].federation_id();
        let ts = nodes[0].info().unwrap().epoch_timestamp;
        let fast_confs = nodes[0]
            .config()
            .l1_policy
            .fast_confirmations
            .expect("fast confirmations enabled for test");
        assert!(fast_confs < nodes[0].config().l1_policy.standard_confirmations);

        // Seed deterministic fee_reserve_grains = 100_000 on all 4 replicas so we can verify
        // exact deduction after fast-conf reorg.
        for n in &nodes {
            let mut st = n.load_state().unwrap();
            st.fee_reserve_grains = 100_000;
            let wtx = n.storage.begin_write().unwrap();
            FedStorage::write_fed_state(&wtx, &st).unwrap();
            wtx.commit().unwrap();
        }

        // 1. Create a small mint quote eligible for fast confirmations.
        let fast_amt = 40_000u64.min(nodes[0].config().l1_policy.fast_mint_max_grains);
        let mq_act = nodes[0]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: fast_amt,
            })
            .unwrap();
        let mq = match run_bft_round(&nodes, &all, 0, ts, mq_act).0 {
            BftActionOutcome::MintQuote(q) => q,
            other => panic!("expected MintQuote, got {other:?}"),
        };
        let (_, dep_hash) = parse_bech32m_for_network(&mq.address, Network::Testnet).unwrap();

        // 2. Fund deposit with exactly `fast_confs` confirmations (< standard_confirmations).
        let (dep_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, fast_amt)]);
        if fast_confs > 1 {
            rpc.mine_empty_blocks(fast_confs - 1);
        }
        let dep_obs: Vec<DepositObservation> = [0, 1, 2]
            .iter()
            .map(|&i| {
                nodes[i]
                    .collect_local_deposit_observations()
                    .unwrap()
                    .into_iter()
                    .find(|o| o.quote_id == mq.quote_id)
                    .expect("guardian must observe fast-confirmed deposit")
            })
            .collect();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: mq.quote_id.clone(),
                l1_txid: dep_txid,
                confirmed_grains: fast_amt,
                confirmations: fast_confs,
                credited_outpoints: dep_obs[0].credited_outpoints.clone(),
                observations: dep_obs,
            },
        );
        assert!(
            nodes[0]
                .storage
                .load_deposit(&mq.quote_id)
                .unwrap()
                .unwrap()
                .used_fast_confirmations
        );

        // 3. Mint eCash so quote transitions to `Issued`.
        let note = Note::new_bearer(fed_id, 0, fast_amt, [0x51; 32]).unwrap();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Mint {
                req: MintRequest {
                    quote_id: mq.quote_id.clone(),
                    tree_id: 0,
                    outputs: vec![MintOutputSpec {
                        amount: fast_amt,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id: note.note_id(),
                        recovery_hint: None,
                    }],
                },
            },
        );

        // Before reorg: no fast-reorg observations emitted.
        assert!(nodes[0]
            .collect_local_fast_reorg_observations()
            .unwrap()
            .is_empty());

        // 4. Simulate L1 reorg orphaning the fast-confirmed deposit transaction!
        rpc.simulate_reorg((fast_confs as usize) + 1, fast_confs + 2);
        let reorg_obs: Vec<FastConfReorgObservation> = [0, 1, 2]
            .iter()
            .map(|&i| {
                let obs = nodes[i].collect_local_fast_reorg_observations().unwrap();
                assert_eq!(obs.len(), 1);
                assert_eq!(obs[0].quote_id, mq.quote_id);
                assert_eq!(obs[0].missing_l1_txid, dep_txid);
                assert_eq!(obs[0].amount_grains, fast_amt);
                obs[0].clone()
            })
            .collect();

        // 5. Commit `BftAction::RecordFastConfReorg` across the 4-node cluster.
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::RecordFastConfReorg {
                quote_id: mq.quote_id.clone(),
                observations: reorg_obs.clone(),
            },
        );

        for n in &nodes {
            assert!(
                n.is_fast_confirmations_paused().unwrap(),
                "#1: fast_confirmations_paused must be true after RecordFastConfReorg"
            );
            let stored = n.storage.load_deposit(&mq.quote_id).unwrap().unwrap();
            assert!(
                stored.fast_reorg_absorbed,
                "#1: fast_reorg_absorbed must be true"
            );
            let st = n.load_state().unwrap();
            assert_eq!(
                st.fee_reserve_grains,
                100_000 - fast_amt,
                "#1: fee_reserve_grains must be deducted by reorg loss"
            );
            assert!(n
                .collect_local_fast_reorg_observations()
                .unwrap()
                .is_empty());
        }

        // 6. Second RecordFastConfReorg on the same already-absorbed quote MUST be rejected.
        let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
        let lgid = nodes[0].expected_leader(next_seq, 0);
        let lidx = (0..4)
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(lgid))
            .unwrap();
        let fidx = (lidx + 1) % 4;
        let dup_prop = nodes[lidx]
            .build_proposal(
                0,
                ts,
                BftAction::RecordFastConfReorg {
                    quote_id: mq.quote_id.clone(),
                    observations: reorg_obs,
                },
            )
            .unwrap();
        assert!(matches!(
            nodes[fidx].handle_prepare(&dup_prop),
            Err(FedError::Conflict(_))
        ));
    }

    #[test]
    fn pr1_review_active_utxo_reservations_in_builders_and_anti_zombie() {
        let rpc = MockScrupleL1Rpc::new(Network::Testnet);
        let nodes = build_distributed_cluster(
            Network::Testnet,
            3,
            4,
            rpc.clone(),
            TestDigestStarkVerifier,
            None,
        );
        let all = [0usize, 1, 2, 3];
        let fed_id = nodes[0].federation_id();
        let ts = nodes[0].info().unwrap().epoch_timestamp;

        // Seed 2 Hot Pool UTXOs: one large (`u_reserved`) and one tiny (`u_tiny < single_input_est_fee + DUST_FLOOR`).
        let hot0 = {
            let mut g = nodes[0].inner.lock().unwrap();
            g.vault_keys
                .derive_address(VaultTier::HotPayoutPool, 0)
                .unwrap()
        };
        let (tx_res, _) =
            rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0.addr_hash, 500_000)]);
        let (tx_tiny, _) =
            rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0.addr_hash, 1_500)]);
        rpc.mine_empty_blocks(6);
        for n in &nodes {
            n.sync_vault_utxos_from_l1().unwrap();
        }
        let all_utxos = nodes[0].storage.list_vault_utxos().unwrap();
        let u_reserved = all_utxos
            .iter()
            .find(|u| u.utxo.txid == tx_res)
            .unwrap()
            .clone();
        let u_tiny = all_utxos
            .iter()
            .find(|u| u.utxo.txid == tx_tiny)
            .unwrap()
            .clone();

        // Persist an active `Broadcast` melt batch (`mb_active`) spending `u_reserved`, while
        // leaving `u_reserved.reserved_by_batch == None` in `VAULT_UTXOS_TABLE` (simulating a
        // post-reorg reservation drop in `VAULT_UTXOS_TABLE`).
        let active_batch = StoredMeltBatch {
            batch_id: "mb_active_res".into(),
            quote_ids: vec!["mlq_dummy_active".into()],
            state: MeltBatchState::Broadcast,
            l1_txid: [0xA1; 32],
            raw_tx_bytes: Vec::new(),
            spent_inputs: vec![PartialInput {
                outpoint: u_reserved.outpoint,
                utxo: u_reserved.utxo.clone(),
            }],
            input_derivation_indices: vec![0],
            input_descriptors: vec![hot0.descriptor.clone()],
            change_descriptor: hot0.descriptor.clone(),
            change_derivation_index: 0,
            change_amount_grains: 0,
            change_out_index: None,
            fee_grains: 5_000,
            rbf_count: 0,
            broadcast_epoch_ts: ts,
            last_retry_epoch_ts: ts,
            pending_rbf_txid: None,
            pending_rbf_raw_tx_bytes: None,
            pending_rbf_fee_grains: None,
            pending_rbf_change_amount_grains: None,
            pending_rbf_change_out_index: None,
            invalidation_txid: None,
            invalidation_raw_tx_bytes: None,
            invalidation_reserved_outpoints: Vec::new(),
        };
        // Persist a second timed-out `Broadcast` batch (`mb_tiny`) spending `u_tiny` (which alone
        // cannot cover `single_input_est_fee + DUST_FLOOR`, so anti-zombie needs an extra input).
        let tiny_batch = StoredMeltBatch {
            batch_id: "mb_tiny_az".into(),
            quote_ids: vec!["mlq_dummy_tiny".into()],
            state: MeltBatchState::Broadcast,
            l1_txid: [0xA2; 32],
            raw_tx_bytes: Vec::new(),
            spent_inputs: vec![PartialInput {
                outpoint: u_tiny.outpoint,
                utxo: u_tiny.utxo.clone(),
            }],
            input_derivation_indices: vec![0],
            input_descriptors: vec![hot0.descriptor.clone()],
            change_descriptor: hot0.descriptor.clone(),
            change_derivation_index: 0,
            change_amount_grains: 0,
            change_out_index: None,
            fee_grains: 5_000,
            rbf_count: 0,
            broadcast_epoch_ts: ts,
            last_retry_epoch_ts: ts,
            pending_rbf_txid: None,
            pending_rbf_raw_tx_bytes: None,
            pending_rbf_fee_grains: None,
            pending_rbf_change_amount_grains: None,
            pending_rbf_change_out_index: None,
            invalidation_txid: None,
            invalidation_raw_tx_bytes: None,
            invalidation_reserved_outpoints: Vec::new(),
        };
        // Queue a pending melt requiring 50_000 grains (could only be funded if `u_reserved` were reused).
        let queued_melt = StoredMeltRecord {
            quote_id: "mlq_queued_c5".into(),
            request_id: Some("req_queued_c5".into()),
            recipient_address: format_address_bech32m(
                Network::Testnet,
                ADDR_VERSION_SQISIGN_L1,
                &[0x33; 32],
            ),
            recipient_addr_version: ADDR_VERSION_SQISIGN_L1,
            recipient_addr_hash: [0x33; 32],
            payout_amount_grains: 50_000,
            fee_reserve_grains: 5_000,
            speed: MeltSpeed::Batched,
            state: MeltState::Pending,
            created_epoch_ts: ts,
            expiry_unix: ts + 3_600,
            in_tree_id: Some(0),
            out_tree_id: Some(0),
            nullifiers: vec![[0x77; 32]],
            pending_out_commitments: Vec::new(),
            pending_hints: Vec::new(),
            fee_grains: 0,
            bind_digest: [0x88; 32],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            batch_id: None,
            l1_txid: None,
            confirmations: 0,
            required_confirmations: 6,
            rbf_count: 0,
            change_leaf_indices: Vec::new(),
            refund_leaf_index: None,
            last_epoch_id: 0,
            last_epoch_timestamp: ts,
            guardian_sigs: Vec::new(),
        };
        for n in &nodes {
            let wtx = n.storage.begin_write().unwrap();
            FedStorage::write_melt_batch_in_wtx(&wtx, &active_batch).unwrap();
            FedStorage::write_melt_batch_in_wtx(&wtx, &tiny_batch).unwrap();
            FedStorage::write_melt_in_wtx(&wtx, &queued_melt).unwrap();
            wtx.commit().unwrap();
        }
        // Confirm `reserved_by_batch` is indeed `None` on `u_reserved` in `VAULT_UTXOS_TABLE`.
        assert!(nodes[0]
            .storage
            .list_vault_utxos()
            .unwrap()
            .iter()
            .find(|u| u.outpoint == u_reserved.outpoint)
            .unwrap()
            .reserved_by_batch
            .is_none());

        // #2: `build_melt_batch_proposal_action` MUST skip `u_reserved` via `active_utxo_reservations()`.
        assert!(
            nodes[0]
                .build_melt_batch_proposal_action()
                .unwrap()
                .is_none(),
            "#2: build_melt_batch_proposal_action must not select outpoint reserved in active melt batch"
        );

        // #3A: `build_anti_zombie_proposal_action` MUST skip `u_reserved` as an extra input.
        let expired_ts = ts + nodes[0].config().l1_policy.melt_timeout_secs + 60;
        for n in &nodes {
            n.set_consensus_timestamp_for_test(expired_ts).unwrap();
        }
        let unconf_obs: Vec<TxConfirmObservation> = [0, 1, 2]
            .iter()
            .map(|&i| {
                nodes[i]
                    .collect_local_tx_observations(&[[0xA2; 32]])
                    .unwrap()[0]
                    .clone()
            })
            .collect();
        assert!(
            nodes[0]
                .build_anti_zombie_proposal_action("mb_tiny_az", unconf_obs.clone())
                .unwrap()
                .is_none(),
            "#3: build_anti_zombie_proposal_action must not select outpoint reserved in active melt batch"
        );

        // #3B: `validate_bft_action(ProposeAntiZombieSweep)` MUST reject a forged proposal pulling `u_reserved`.
        let mut forged_inputs = vec![
            PartialInput {
                outpoint: u_tiny.outpoint,
                utxo: u_tiny.utxo.clone(),
            },
            PartialInput {
                outpoint: u_reserved.outpoint,
                utxo: u_reserved.utxo.clone(),
            },
        ];
        forged_inputs.sort_by_key(|i| i.outpoint);
        let total_in: u64 = forged_inputs.iter().map(|i| i.utxo.output.amount).sum();
        let est_fee = crate::vault::estimate_multisig_tx_fee(
            2,
            1,
            3,
            4,
            &nodes[0].config().hot_signer_policy,
        )
        .max(nodes[0].config().hot_signer_policy.min_tx_fee_grains);
        let outs = vec![Output::new_v2(hot0.addr_hash, total_in - est_fee)];
        let sweep_tx = Transaction {
            inputs: forged_inputs.iter().map(|i| i.outpoint).collect(),
            outputs: outs.clone(),
            auth: Vec::new(),
            coinbase_height: None,
        };
        let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
        let lgid = nodes[0].expected_leader(next_seq, 0);
        let lidx = (0..4)
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(lgid))
            .unwrap();
        let fidx = (lidx + 1) % 4;
        let forged_prop = nodes[lidx]
            .build_proposal(
                0,
                expired_ts,
                BftAction::ProposeAntiZombieSweep {
                    batch_id: "mb_tiny_az".into(),
                    invalidation_txid: sweep_tx.txid(),
                    inputs: forged_inputs,
                    outputs: outs,
                    fee_grains: est_fee,
                    unsigned_tx_bytes: sweep_tx.to_bytes(),
                    unconfirmed_observations: unconf_obs,
                },
            )
            .unwrap();
        assert!(
            matches!(
                nodes[fidx].handle_prepare(&forged_prop),
                Err(FedError::PolicyViolation(_))
            ),
            "#3: validate_bft_action(ProposeAntiZombieSweep) must reject extra input in active_utxo_reservations()"
        );

        // #3C: `sign_local_anti_zombie_sweep` MUST also reject signing if `batch` is in `Invalidating`
        // state referencing `u_reserved` (which is reserved by `mb_active_res`).
        let mut inv_batch = tiny_batch;
        inv_batch.state = MeltBatchState::Invalidating;
        inv_batch.invalidation_txid = Some(sweep_tx.txid());
        inv_batch.invalidation_raw_tx_bytes = Some(sweep_tx.to_bytes());
        inv_batch.invalidation_reserved_outpoints = vec![u_reserved.outpoint];
        let wtx = nodes[0].storage.begin_write().unwrap();
        FedStorage::write_melt_batch_in_wtx(&wtx, &inv_batch).unwrap();
        wtx.commit().unwrap();
        assert!(
            matches!(
                nodes[0].sign_local_anti_zombie_sweep("mb_tiny_az"),
                Err(FedError::PolicyViolation(_))
            ),
            "#3: sign_local_anti_zombie_sweep must reject extra input reserved by another active batch"
        );
        let _ = (all, fed_id);
    }

    #[test]
    fn pr1_review_gov_cert_replay_tier_guard_ttl_and_quote_sig_cap() {
        let rpc = MockScrupleL1Rpc::new(Network::Testnet);
        let nodes =
            build_distributed_cluster(Network::Testnet, 3, 4, rpc, TestDigestStarkVerifier, None);
        let all = [0usize, 1, 2, 3];
        let fed_id = nodes[0].federation_id();
        let ts = nodes[0].info().unwrap().epoch_timestamp;

        let leader_and_follower = |nodes: &[FederationEngine<_, _>]| -> (usize, usize) {
            let seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
            let lgid = nodes[0].expected_leader(seq, 0);
            let lidx = (0..4)
                .find(|&i| nodes[i].quorum().local_guardian_id() == Some(lgid))
                .unwrap();
            (lidx, (lidx + 1) % 4)
        };

        // --- #9: GovernanceCert replay protection across epochs <= max_epoch_seq ---
        let rot_cert = GovernanceCert::sign_with_quorums(
            fed_id,
            GovernanceActionKind::ForceRotateTree,
            GovernanceCert::payload_hash_force_rotate_tree(),
            777,
            100,
            &[nodes[0].quorum(), nodes[1].quorum(), nodes[2].quorum()],
        )
        .unwrap();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::RotateTree {
                force: true,
                gov_cert: Some(rot_cert.clone()),
            },
        );
        assert_eq!(nodes[0].info().unwrap().trees.active_tree_id, 1);

        // Replaying the exact same committed GovernanceCert on the next epoch (<= 100) MUST fail!
        let (lidx, fidx) = leader_and_follower(&nodes);
        let replay_rot = nodes[lidx]
            .build_proposal(
                0,
                ts,
                BftAction::RotateTree {
                    force: true,
                    gov_cert: Some(rot_cert),
                },
            )
            .unwrap();
        assert!(
            matches!(
                nodes[fidx].handle_prepare(&replay_rot),
                Err(FedError::InvalidRequest(_))
            ),
            "#9: replaying a committed ForceRotateTree GovernanceCert MUST be rejected"
        );

        let rfc_cert = GovernanceCert::sign_with_quorums(
            fed_id,
            GovernanceActionKind::ResetFastConfs,
            GovernanceCert::payload_hash_reset_fast_confs(),
            888,
            100,
            &[nodes[0].quorum(), nodes[1].quorum(), nodes[2].quorum()],
        )
        .unwrap();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::ResetFastConfs {
                gov_cert: rfc_cert.clone(),
            },
        );
        let (lidx2, fidx2) = leader_and_follower(&nodes);
        let replay_rfc = nodes[lidx2]
            .build_proposal(0, ts, BftAction::ResetFastConfs { gov_cert: rfc_cert })
            .unwrap();
        assert!(
            matches!(
                nodes[fidx2].handle_prepare(&replay_rfc),
                Err(FedError::InvalidRequest(_))
            ),
            "#9: replaying a committed ResetFastConfs GovernanceCert MUST be rejected"
        );
        // Fresh nonce succeeds.
        let fresh_rfc_cert = GovernanceCert::sign_with_quorums(
            fed_id,
            GovernanceActionKind::ResetFastConfs,
            GovernanceCert::payload_hash_reset_fast_confs(),
            889,
            100,
            &[nodes[0].quorum(), nodes[1].quorum(), nodes[2].quorum()],
        )
        .unwrap();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::ResetFastConfs {
                gov_cert: fresh_rfc_cert,
            },
        );

        // --- #10: Deterministic Hot Pool cap guard in CreateMintQuote ---
        let hot1_addr = {
            let mut g = nodes[0].inner.lock().unwrap();
            g.vault_keys
                .derive_address(VaultTier::HotPayoutPool, 1)
                .unwrap()
                .address
        };
        let over_cap_amt = nodes[0].config().hot_signer_policy.hot_pool_cap_grains + 1;
        assert!(over_cap_amt <= nodes[0].config().limits.max_mint_grains);
        let (lidx3, fidx3) = leader_and_follower(&nodes);
        let over_cap_prop = nodes[lidx3]
            .build_proposal(
                0,
                ts,
                BftAction::CreateMintQuote {
                    quote_id: "mq_over_hot_cap".into(),
                    deposit_index: 1,
                    amount_grains: over_cap_amt,
                    created_unix: ts,
                    expiry_unix: ts + nodes[0].config().mint_quote_ttl_secs,
                    monitor_until_unix: ts
                        + nodes[0].config().mint_quote_ttl_secs
                        + nodes[0].config().l1_policy.late_deposit_monitor_secs,
                    is_hot_address: true,
                    address: hot1_addr.clone(),
                },
            )
            .unwrap();
        assert!(
            matches!(
                nodes[fidx3].handle_prepare(&over_cap_prop),
                Err(FedError::PolicyViolation(_))
            ),
            "#10: CreateMintQuote with is_hot_address=true and amount > hot_pool_cap_grains MUST be rejected"
        );

        // --- #11: Deterministic quote TTL & monitor window bounds ---
        let mint_bad_expiry = nodes[lidx3]
            .build_proposal(
                0,
                ts,
                BftAction::CreateMintQuote {
                    quote_id: "mq_inf_expiry".into(),
                    deposit_index: 1,
                    amount_grains: 50_000,
                    created_unix: ts,
                    expiry_unix: u64::MAX,
                    monitor_until_unix: u64::MAX,
                    is_hot_address: true,
                    address: hot1_addr.clone(),
                },
            )
            .unwrap();
        assert!(
            matches!(
                nodes[fidx3].handle_prepare(&mint_bad_expiry),
                Err(FedError::PolicyViolation(_))
            ),
            "#11: CreateMintQuote with expiry_unix = u64::MAX MUST be rejected"
        );

        let mint_bad_monitor = nodes[lidx3]
            .build_proposal(
                0,
                ts,
                BftAction::CreateMintQuote {
                    quote_id: "mq_inf_monitor".into(),
                    deposit_index: 1,
                    amount_grains: 50_000,
                    created_unix: ts,
                    expiry_unix: ts + nodes[0].config().mint_quote_ttl_secs,
                    monitor_until_unix: u64::MAX,
                    is_hot_address: true,
                    address: hot1_addr.clone(),
                },
            )
            .unwrap();
        assert!(
            matches!(
                nodes[fidx3].handle_prepare(&mint_bad_monitor),
                Err(FedError::PolicyViolation(_))
            ),
            "#11: CreateMintQuote with monitor_until_unix = u64::MAX MUST be rejected"
        );

        let mint_bad_created = nodes[lidx3]
            .build_proposal(
                0,
                ts,
                BftAction::CreateMintQuote {
                    quote_id: "mq_bad_created".into(),
                    deposit_index: 1,
                    amount_grains: 50_000,
                    created_unix: ts + 1,
                    expiry_unix: ts + 1 + nodes[0].config().mint_quote_ttl_secs,
                    monitor_until_unix: ts + 1 + nodes[0].config().mint_quote_ttl_secs,
                    is_hot_address: true,
                    address: hot1_addr,
                },
            )
            .unwrap();
        assert!(
            matches!(
                nodes[fidx3].handle_prepare(&mint_bad_created),
                Err(FedError::InvalidRequest(_))
            ),
            "#11: CreateMintQuote with created_unix != state.epoch_timestamp MUST be rejected"
        );

        let rx_addr =
            format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &[0x21; 32]);
        let melt_bad_expiry = nodes[lidx3]
            .build_proposal(
                0,
                ts,
                BftAction::CreateMeltQuote {
                    quote_id: "mlq_inf_expiry".into(),
                    req: MeltQuoteRequest {
                        address: rx_addr.clone(),
                        amount_grains: 50_000,
                        speed: MeltSpeed::Batched,
                    },
                    fee_reserve_grains: nodes[0].config().fees.min_melt_fee_reserve_grains,
                    created_unix: ts,
                    expiry_unix: u64::MAX,
                },
            )
            .unwrap();
        assert!(
            matches!(
                nodes[fidx3].handle_prepare(&melt_bad_expiry),
                Err(FedError::PolicyViolation(_))
            ),
            "#11: CreateMeltQuote with expiry_unix = u64::MAX MUST be rejected"
        );

        let melt_bad_created = nodes[lidx3]
            .build_proposal(
                0,
                ts,
                BftAction::CreateMeltQuote {
                    quote_id: "mlq_bad_created".into(),
                    req: MeltQuoteRequest {
                        address: rx_addr,
                        amount_grains: 50_000,
                        speed: MeltSpeed::Batched,
                    },
                    fee_reserve_grains: nodes[0].config().fees.min_melt_fee_reserve_grains,
                    created_unix: ts - 1,
                    expiry_unix: ts - 1 + nodes[0].config().melt_quote_ttl_secs,
                },
            )
            .unwrap();
        assert!(
            matches!(
                nodes[fidx3].handle_prepare(&melt_bad_created),
                Err(FedError::InvalidRequest(_))
            ),
            "#11: CreateMeltQuote with created_unix != state.epoch_timestamp MUST be rejected"
        );

        // --- #5: Server-side verify_mint_quote_sigs vector cap ---
        let mq_act = nodes[0]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 50_000,
            })
            .unwrap();
        let (created_mq, _commit_qc) = match run_bft_round(&nodes, &all, 0, ts, mq_act) {
            (BftActionOutcome::MintQuote(q), cqc) => (q, cqc),
            other => panic!("expected MintQuote, got {other:?}"),
        };
        let mut valid_mq = nodes[0].get_mint_quote(&created_mq.quote_id).unwrap();
        nodes[0].verify_mint_quote_sigs(&valid_mq).unwrap();
        let extra = valid_mq.guardian_sigs[0].clone();
        while valid_mq.guardian_sigs.len() <= nodes[0].quorum().guardians.len() {
            valid_mq.guardian_sigs.push(extra.clone());
        }
        assert!(
            matches!(
                nodes[0].verify_mint_quote_sigs(&valid_mq),
                Err(FedError::Quorum(_))
            ),
            "#5: verify_mint_quote_sigs must reject guardian_sigs.len() > guardians.len()"
        );
    }

    #[test]
    fn storage_compaction_b64_compat_and_bounded_retention_pruning() {
        // 1. Verify b64_bytes / b64_opt_bytes compact encoding AND backwards-compatible
        //    deserialization of legacy JSON `[u8]` byte arrays!
        let fake_sig = vec![0xABu8; crate::MLDSA65_SIG_LEN];
        let pv = PrepareVote {
            federation_id: [1u8; 32],
            epoch_seq: 7,
            view: 0,
            proposal_hash: [2u8; 32],
            action_digest: [3u8; 32],
            voter_id: 1,
            sig: fake_sig.clone(),
        };
        let compact_json = serde_json::to_vec(&pv).unwrap();
        assert!(
            compact_json.len() < 5_000,
            "base64-encoded ML-DSA-65 PrepareVote should be ~4.6 KB (not ~12 KB), got {}",
            compact_json.len()
        );
        let decoded: PrepareVote = serde_json::from_slice(&compact_json).unwrap();
        assert_eq!(decoded, pv);

        // Legacy JSON array `[u8]` must still deserialize seamlessly.
        let legacy_json = serde_json::json!({
            "federation_id": pv.federation_id,
            "epoch_seq": pv.epoch_seq,
            "view": pv.view,
            "proposal_hash": pv.proposal_hash,
            "action_digest": pv.action_digest,
            "voter_id": pv.voter_id,
            "sig": fake_sig,
        });
        let decoded_legacy: PrepareVote = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(decoded_legacy, pv);

        // 2. Verify EPOCHS_TABLE auto-pruning, SWAP_IDEMPOTENCY_TABLE pointer deduplication & TTL
        //    pruning, BFT_LOG_TABLE rolling retention pruning, and on-disk redb compaction!
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("prune_test.redb");
        let _rpc = MockScrupleL1Rpc::new(Network::Devnet);
        let nodes = build_distributed_cluster(
            Network::Devnet,
            3,
            4,
            _rpc.clone(),
            TestDigestStarkVerifier,
            None,
        );
        let all = [0usize, 1, 2, 3];
        let mut ts = nodes[0].info().unwrap().epoch_timestamp;

        // Run 80 distributed BFT epochs (past EPOCHS_TABLE_KEEP_TAIL = 64) including a mint,
        // swaps, and a tree rotation so we verify BOTH active & retired tree headers survive!
        let mq_act = nodes[0]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 500_000,
            })
            .unwrap();
        let (mq, _) = match run_bft_round(&nodes, &all, 0, ts, mq_act) {
            (BftActionOutcome::MintQuote(q), cqc) => (q, cqc),
            other => panic!("expected MintQuote, got {other:?}"),
        };
        let (_v, dep_hash) = parse_bech32m_for_network(&mq.address, Network::Devnet).unwrap();
        _rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 500_000)]);
        _rpc.mine_empty_blocks(3);
        let obs: Vec<DepositObservation> = all
            .iter()
            .flat_map(|&i| nodes[i].collect_local_deposit_observations().unwrap())
            .collect();
        let l1_txid = obs[0].l1_txid;
        let outpoints = obs[0].credited_outpoints.clone();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: mq.quote_id.clone(),
                l1_txid,
                confirmed_grains: 500_000,
                confirmations: 3,
                credited_outpoints: outpoints,
                observations: obs,
            },
        );

        let secret0 = [0x11u8; 32];
        let note_id0 = compute_note_id(&secret0);
        let cm0 = compute_commitment(
            &nodes[0].federation_id(),
            0,
            500_000,
            &BEARER_LOCK_HASH,
            &note_id0,
        )
        .unwrap();
        let nf0 =
            scruple_cash_core::compute_nullifier(&nodes[0].federation_id(), 0, &cm0, &secret0);
        let mint_req = MintRequest {
            quote_id: mq.quote_id.clone(),
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 500_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: note_id0,
                recovery_hint: None,
            }],
        };
        let (mint_resp, _) =
            match run_bft_round(&nodes, &all, 0, ts, BftAction::Mint { req: mint_req }) {
                (BftActionOutcome::MintResponse(r), cqc) => (r, cqc),
                other => panic!("expected MintResponse, got {other:?}"),
            };

        // Perform a swap at timestamp `ts`, verify deduplicated idempotency lookup by BOTH
        // request_id AND (in_tree_id, nf0)!
        let swap_fee = nodes[0].config().fees.swap_fee_grains;
        let secret1 = [0x22u8; 32];
        let note_id1 = compute_note_id(&secret1);
        let cm1 = compute_commitment(
            &nodes[0].federation_id(),
            0,
            500_000 - swap_fee,
            &BEARER_LOCK_HASH,
            &note_id1,
        )
        .unwrap();
        let bind1 = compute_swap_bind_digest("swap_prune_1", &[]);
        let stmt1 = SwapMeltStatement {
            federation_id: nodes[0].federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf0],
            out_commitments: vec![cm1],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: swap_fee,
            bind_digest: bind1,
        };
        let swap_req1 = SwapRequest {
            request_id: "swap_prune_1".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf0],
            out_commitments: vec![cm1],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: swap_fee,
            bind_digest: bind1,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt1)),
            lock_witnesses: Vec::new(),
            recovery_hints: Vec::new(),
        };
        let (swap_resp1, _) = match run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Swap {
                req: swap_req1.clone(),
            },
        ) {
            (BftActionOutcome::SwapResponse(r), cqc) => (r, cqc),
            other => panic!("expected SwapResponse, got {other:?}"),
        };
        // Lookup by request_id AND by nullifier pointer both succeed and match!
        let by_req = nodes[0]
            .cached_swap_response(&swap_req1)
            .unwrap()
            .expect("swap idempotency lookup by request_id must hit");
        assert_eq!(by_req, swap_resp1);
        let mut alt_req = swap_req1.clone();
        alt_req.request_id = "different_req_id".into();
        let by_nf_ptr = nodes[0]
            .cached_swap_response(&alt_req)
            .unwrap()
            .expect("secondary nf pointer must resolve cached SwapResponse");
        assert_eq!(by_nf_ptr, swap_resp1);
        alt_req.out_commitments[0][0] ^= 0xFF;
        assert!(
            matches!(
                nodes[0].cached_swap_response(&alt_req),
                Err(FedError::Conflict(_))
            ),
            "secondary nf pointer must detect parameter mismatch under different request_id"
        );

        // Save the earliest log entry before advancing 75+ epochs & advancing clock past retention.
        let earliest_log_entry = nodes[0].bft_log_from(1, 1).unwrap().remove(0);

        // Force-rotate tree 0 -> RETIRED (tree 1 -> ACTIVE), then run 75 clock ticks advancing
        // time by +15 days (> 7-day BFT log retention & > 14-day swap idempotency retention).
        let rot_cert = GovernanceCert::sign_with_quorums(
            nodes[0].federation_id(),
            GovernanceActionKind::ForceRotateTree,
            GovernanceCert::payload_hash_force_rotate_tree(),
            999,
            nodes[0].bft_replica_state().unwrap().current_epoch_seq + 10,
            &[nodes[0].quorum(), nodes[1].quorum(), nodes[2].quorum()],
        )
        .unwrap();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::RotateTree {
                force: true,
                gov_cert: Some(rot_cert),
            },
        );

        for _ in 0..75 {
            // Advance clock by 300s each tick (`DEFAULT_MAX_CLOCK_STEP_SECS`) -> +22,500s total.
            ts += 300;
            let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
            let samples: Vec<(u8, u64, Vec<u8>)> = all
                .iter()
                .map(|&i| {
                    nodes[i]
                        .sign_local_clock_sample_for_epoch(next_seq, ts)
                        .unwrap()
                })
                .collect();
            run_bft_round(
                &nodes,
                &all,
                0,
                ts,
                BftAction::AdvanceClock {
                    epoch_timestamp: ts,
                    samples,
                },
            );
        }

        // EPOCHS_TABLE was auto-pruned on every commit: rows stay bounded near EPOCHS_TABLE_KEEP_TAIL!
        let (epoch_rows, log_rows_before, idem_rows_before) =
            nodes[0].storage_table_counts().unwrap();
        assert!(
            epoch_rows <= (EPOCHS_TABLE_KEEP_TAIL as usize) + 4,
            "EPOCHS_TABLE should stay bounded by EPOCHS_TABLE_KEEP_TAIL, got {epoch_rows}"
        );
        assert!(log_rows_before >= 78);
        assert!(idem_rows_before >= 2);

        // Retired tree 0 AND active tree 1 MUST both still serve full M-of-N attested roots!
        let root0 = nodes[0].merkle_root(0).unwrap();
        assert!(
            root0.guardian_sigs.len() >= 3,
            "retired tree 0 must preserve its finalized M-of-N quorum epoch header"
        );
        let root1 = nodes[0].merkle_root(1).unwrap();
        assert!(
            root1.guardian_sigs.len() >= 3,
            "active tree 1 must serve its finalized M-of-N quorum epoch header"
        );

        // Run bounded retention maintenance pruning with min_keep_epochs = 10, 10,000s BFT log
        // retention, and 15,000s swap idempotency retention (clock advanced +22,500s).
        let report = nodes[0]
            .prune_storage_maintenance(10_000, 10, 15_000, 500)
            .unwrap();
        assert!(
            report.bft_log_pruned > 0,
            "old BFT_LOG_TABLE entries past retention cutoff must be pruned"
        );
        assert_eq!(
            report.swap_idempotency_pruned, 1,
            "expired SWAP_IDEMPOTENCY_TABLE entry past retention cutoff must be pruned"
        );

        let (_ep2, log_rows_after, idem_rows_after) = nodes[0].storage_table_counts().unwrap();
        assert!(log_rows_after < log_rows_before && log_rows_after >= 10);
        assert_eq!(
            idem_rows_after, 0,
            "both req: and nf: pointer rows must be removed"
        );

        // Querying pruned from_seq = 1 must cleanly return empty (not a gapped sequence), and
        // earliest_bft_log_seq() must advance past 1.
        assert!(
            nodes[0].earliest_bft_log_seq().unwrap().unwrap_or(0) > 1,
            "earliest_bft_log_seq must advance after pruning old BFT_LOG_TABLE entries"
        );
        assert!(
            nodes[0].bft_log_from(1, 10).unwrap().is_empty(),
            "pruned from_seq=1 must return empty so lagging peers fall back cleanly"
        );
        // Replaying an already-committed & pruned historical BftLogEntry must be idempotently Ok(()).
        nodes[0]
            .replay_committed_entry(&earliest_log_entry)
            .expect("replaying an already-committed pruned entry must succeed idempotently");

        // Verify on-disk FedStorage::compact() succeeds cleanly.
        let mut disk_store = FedStorage::open(&db_path).unwrap();
        let _ = disk_store.compact().unwrap();
    }

    #[test]
    fn legacy_swap_idempotency_and_bounded_epoch_prune_compat() {
        use crate::storage::{EPOCHS_TABLE, MERKLE_TREE_META_TABLE, SWAP_IDEMPOTENCY_TABLE};

        let store = FedStorage::in_memory().unwrap();

        // 1. Pre-upgrade `StoredSwapIdempotency` rows serialize `SwapResponse.new_root` via
        //    `hex32` (64-char hex string) and `guardian_sigs` via legacy `GuardianSignature`
        //    hex objects. Both `req:` and legacy full-row `nf:` entries MUST decode cleanly
        //    through `load_swap_idempotency` AND `load_swap_idempotency_in_wtx`.
        let legacy_entry = StoredSwapIdempotency {
            request_hash: [0x12u8; 32],
            response: SwapResponse {
                request_id: "legacy-swap-1".into(),
                out_tree_id: 0,
                leaf_indices: vec![4, 5],
                new_root: [0x07u8; 32],
                epoch_id: 42,
                epoch_timestamp: 1_700_000_042,
                guardian_sigs: vec![
                    GuardianSignature {
                        guardian_id: 0,
                        signature: vec![0xAA; 64],
                    },
                    GuardianSignature {
                        guardian_id: 1,
                        signature: vec![0xBB; 64],
                    },
                ],
            },
        };
        let legacy_json = serde_json::to_vec(&legacy_entry).unwrap();
        let legacy_json_str = std::str::from_utf8(&legacy_json).unwrap();
        assert!(
            legacy_json_str.contains(&hex::encode([0x07u8; 32])),
            "legacy SwapResponse must encode new_root as hex32"
        );
        assert!(
            legacy_json_str.contains("\"guardian_id\""),
            "legacy SwapResponse must encode guardian_sigs in legacy GuardianSignature shape"
        );

        let nf0_req = [0x33u8; 32];
        let nf0_full = [0x44u8; 32];
        {
            let wtx = store.begin_write().unwrap();
            {
                let mut tbl = wtx.open_table(SWAP_IDEMPOTENCY_TABLE).unwrap();
                tbl.insert(
                    FedStorage::swap_req_key("legacy-swap-1").as_str(),
                    legacy_json.as_slice(),
                )
                .unwrap();
                // Legacy pre-PR#4 DBs stored the full row under `nf:<tree>:<nf0>` as well.
                tbl.insert(
                    FedStorage::swap_nf_key(0, &nf0_full).as_str(),
                    legacy_json.as_slice(),
                )
                .unwrap();
            }
            wtx.commit().unwrap();
        }

        // Read back via `load_swap_idempotency` (both `req:` and legacy full `nf:` paths).
        let decoded_req = store
            .load_swap_idempotency("legacy-swap-1", 0, &nf0_req)
            .unwrap()
            .expect("legacy req: swap idempotency row must decode");
        assert_eq!(decoded_req.request_hash, legacy_entry.request_hash);
        assert_eq!(decoded_req.response, legacy_entry.response);

        let decoded_nf = store
            .load_swap_idempotency("different-req-id", 0, &nf0_full)
            .unwrap()
            .expect("legacy full nf: swap idempotency row must decode");
        assert_eq!(decoded_nf.request_hash, legacy_entry.request_hash);
        assert_eq!(decoded_nf.response, legacy_entry.response);

        // Read back inside a write txn via `load_swap_idempotency_in_wtx`.
        {
            let wtx = store.begin_write().unwrap();
            let decoded_wtx =
                FedStorage::load_swap_idempotency_in_wtx(&wtx, "legacy-swap-1", 0, &nf0_req)
                    .unwrap()
                    .expect("legacy req: swap row must decode in wtx");
            assert_eq!(decoded_wtx.response, legacy_entry.response);
            let decoded_wtx_nf =
                FedStorage::load_swap_idempotency_in_wtx(&wtx, "other-req", 0, &nf0_full)
                    .unwrap()
                    .expect("legacy full nf: swap row must decode in wtx");
            assert_eq!(decoded_wtx_nf.response, legacy_entry.response);
        }

        // 2. Pre-upgrade `StoredEpochHeader` rows with legacy hex `GuardianSignature` objects
        //    must decode cleanly, AND bounded `prune_superseded_epochs_in_wtx(..., max_delete)`
        //    must delete at most `max_delete` rows per call while preserving `keep_tail` + the
        //    best quorum header for every live tree across successive passes.
        {
            let wtx = store.begin_write().unwrap();
            {
                let mut tree_tbl = wtx.open_table(MERKLE_TREE_META_TABLE).unwrap();
                let t0 = StoredTreeMeta {
                    tree_id: 0,
                    state: TreeState::Retired,
                    leaf_count: 10,
                    current_root: [0x10u8; 32],
                    final_root: Some([0x10u8; 32]),
                    created_at_epoch: 1,
                    retired_at_epoch: Some(5),
                    sunset_unix: Some(2_000_000_000),
                    rolling_roots: std::collections::VecDeque::from([[0x10u8; 32]]),
                };
                let t1 = StoredTreeMeta {
                    tree_id: 1,
                    state: TreeState::Active,
                    leaf_count: 5,
                    current_root: [0x20u8; 32],
                    final_root: None,
                    created_at_epoch: 6,
                    retired_at_epoch: None,
                    sunset_unix: None,
                    rolling_roots: std::collections::VecDeque::from([[0x20u8; 32]]),
                };
                tree_tbl
                    .insert(0u32, serde_json::to_vec(&t0).unwrap().as_slice())
                    .unwrap();
                tree_tbl
                    .insert(1u32, serde_json::to_vec(&t1).unwrap().as_slice())
                    .unwrap();

                let mut ep_tbl = wtx.open_table(EPOCHS_TABLE).unwrap();
                // Legacy JSON shape for epoch 4 (retired tree 0, quorum=2 sigs).
                let legacy_epoch_json = serde_json::json!({
                    "epoch_id": 4u64,
                    "epoch_timestamp": 1_700_000_004u64,
                    "active_tree_id": 0u32,
                    "tree_id": 0u32,
                    "leaf_count": 10u32,
                    "anchor_root": vec![0x10u8; 32],
                    "guardian_sigs": [
                        { "guardian_id": 0, "signature": hex::encode([0x55u8; 32]) },
                        { "guardian_id": 1, "signature": hex::encode([0x66u8; 32]) }
                    ]
                });
                let legacy_epoch_bytes = serde_json::to_vec(&legacy_epoch_json).unwrap();
                ep_tbl.insert(4u64, legacy_epoch_bytes.as_slice()).unwrap();

                let quorum_sigs = vec![
                    GuardianSignature {
                        guardian_id: 0,
                        signature: vec![0x77; 32],
                    },
                    GuardianSignature {
                        guardian_id: 1,
                        signature: vec![0x88; 32],
                    },
                ];
                // Epochs 1..=3 (old tree 0), epoch 5 (non-quorum tree 0), epochs 6..=15 (tree 1).
                for eid in [1u64, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] {
                    let (tid, sigs) = if eid <= 3 {
                        (0, quorum_sigs.clone())
                    } else if eid == 5 {
                        (0, Vec::new()) // non-quorum header above epoch 4
                    } else {
                        (1, quorum_sigs.clone())
                    };
                    let hdr = StoredEpochHeader {
                        epoch_id: eid,
                        epoch_timestamp: 1_700_000_000 + eid,
                        active_tree_id: tid,
                        tree_id: tid,
                        leaf_count: eid as u32,
                        anchor_root: [eid as u8; 32],
                        guardian_sigs: sigs,
                    };
                    ep_tbl
                        .insert(eid, serde_json::to_vec(&hdr).unwrap().as_slice())
                        .unwrap();
                }
            }
            wtx.commit().unwrap();
        }

        // Verify legacy epoch 4 decodes cleanly.
        let ep4 = store
            .load_epoch(4)
            .unwrap()
            .expect("legacy StoredEpochHeader must decode");
        assert_eq!(ep4.guardian_sigs.len(), 2);
        assert_eq!(ep4.guardian_sigs[0].signature, vec![0x55u8; 32]);

        // Bounded pruning with keep_tail=2 (keeps 13, 14, 15) and max_delete=2 per pass.
        // Total rows = 15; expected final rows = 4 (tail 13, 14, 15 + retired tree 0 quorum epoch 4).
        let mut total_deleted = 0usize;
        let mut passes = 0usize;
        loop {
            let wtx = store.begin_write().unwrap();
            let deleted = FedStorage::prune_superseded_epochs_in_wtx(&wtx, 15, 2, 2, 2).unwrap();
            wtx.commit().unwrap();
            assert!(
                deleted <= 2,
                "bounded epoch prune must never delete more than max_delete=2 rows per pass, got {deleted}"
            );
            total_deleted += deleted;
            passes += 1;
            if deleted == 0 || passes > 20 {
                break;
            }
        }
        assert!(
            passes >= 4,
            "should drain incrementally across multiple bounded passes"
        );
        assert_eq!(
            total_deleted, 11,
            "15 - 4 kept rows = 11 superseded rows pruned"
        );
        assert_eq!(store.epoch_count().unwrap(), 4);
        assert!(
            store.load_epoch(4).unwrap().is_some(),
            "retired tree 0's highest quorum epoch (4) MUST survive bounded pruning"
        );
        assert!(
            store.load_epoch(5).unwrap().is_none(),
            "non-quorum epoch 5 for tree 0 should be pruned once quorum epoch 4 is preserved"
        );
        for eid in [13u64, 14, 15] {
            assert!(
                store.load_epoch(eid).unwrap().is_some(),
                "keep_tail epoch {eid} must survive"
            );
        }
    }

    #[test]
    fn pentest_round2_distributed_expiry_and_oversized_deposit_auto_split() {
        // 1. Unit tests for `split_deposit_amount`: exact, uneven, and even-distribution balancing
        //    whenever a valid `[min, max]` partition exists.
        assert_eq!(split_deposit_amount(5_000, 1_000, 10_000), vec![5_000]);
        assert_eq!(split_deposit_amount(10_000, 1_000, 10_000), vec![10_000]);
        assert_eq!(
            split_deposit_amount(25_000, 1_000, 10_000),
            vec![10_000, 10_000, 5_000]
        );
        // 20,500 with min=1,000, max=10,000 -> even distribution across 3 chunks (no <min remainder!)
        let balanced = split_deposit_amount(20_500, 1_000, 10_000);
        assert_eq!(balanced.iter().sum::<u64>(), 20_500);
        assert!(balanced.iter().all(|&c| (1_000..=10_000).contains(&c)));
        assert_eq!(balanced, vec![6_834, 6_833, 6_833]);
        // Tight bounds edge case: 15,500 with min=5,000, max=6,000 -> [5,167, 5,167, 5,166]
        let tight = split_deposit_amount(15_500, 5_000, 6_000);
        assert_eq!(tight.iter().sum::<u64>(), 15_500);
        assert!(tight.iter().all(|&c| (5_000..=6_000).contains(&c)));
        assert_eq!(tight, vec![5_167, 5_167, 5_166]);

        // 2. Build a 4-guardian distributed cluster (default max_mint_grains = 100B grains).
        let rpc = MockScrupleL1Rpc::new(Network::Devnet);
        let nodes = build_distributed_cluster(
            Network::Devnet,
            3,
            4,
            rpc.clone(),
            TestDigestStarkVerifier,
            None,
        );
        let max_mint = nodes[0].config().limits.max_mint_grains;
        let all = [0usize, 1, 2, 3];
        let quorum3 = [0usize, 1, 2]; // Node 3 lags so we can verify `replay_committed_entry`!
        let mut ts = nodes[0].info().unwrap().epoch_timestamp;

        // --- Fix #1: AdvanceClock deterministically expires unpaid mint & melt quotes ---
        let mq_exp_act = nodes[0]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 50_000,
            })
            .unwrap();
        let (mq_exp, _) = match run_bft_round(&nodes, &all, 0, ts, mq_exp_act) {
            (BftActionOutcome::MintQuote(q), cqc) => (q, cqc),
            other => panic!("expected MintQuote, got {other:?}"),
        };
        let dest = format_address_bech32m(
            Network::Devnet,
            scruple_cash_core::ADDR_VERSION_SQISIGN_L1,
            &[0x77; 32],
        );
        let melt_exp_act = nodes[0]
            .build_create_melt_quote_action(MeltQuoteRequest {
                address: dest,
                amount_grains: 10_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let (melt_exp, _) = match run_bft_round(&nodes, &all, 0, ts, melt_exp_act) {
            (BftActionOutcome::MeltQuote(q), cqc) => (q, cqc),
            other => panic!("expected MeltQuote, got {other:?}"),
        };

        // Advance consensus clock past both quote expiries in valid <= 300s steps.
        let target_ts = mq_exp.expiry_unix.max(melt_exp.expiry_unix) + 10;
        while ts <= target_ts {
            ts += DEFAULT_MAX_CLOCK_STEP_SECS;
            let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
            let samples: Vec<(u8, u64, Vec<u8>)> = quorum3
                .iter()
                .map(|&i| {
                    nodes[i]
                        .sign_local_clock_sample_for_epoch(next_seq, ts)
                        .unwrap()
                })
                .collect();
            run_bft_round(
                &nodes,
                &all,
                0,
                ts,
                BftAction::AdvanceClock {
                    epoch_timestamp: ts,
                    samples,
                },
            );
        }
        for &i in &all {
            let q = nodes[i].get_mint_quote(&mq_exp.quote_id).unwrap();
            assert_eq!(
                q.state,
                MintQuoteState::Expired,
                "guardian {i} must transition unpaid mint quote to Expired on AdvanceClock"
            );
            let m = nodes[i].get_melt_quote(&melt_exp.quote_id).unwrap();
            assert_eq!(
                m.state,
                MeltState::Expired,
                "guardian {i} must transition unpaid melt quote to Expired on AdvanceClock"
            );
        }

        // --- Fix #7: Oversized deposit (> max_mint_grains) auto-splits across primary + supplementals ---
        // Commit on quorum3 ([0, 1, 2]) while node 3 lags, then catch up node 3 via replay!
        let mq_big_act = nodes[0]
            .build_create_mint_quote_action(&MintQuoteRequest {
                amount_grains: 500_000,
            })
            .unwrap();
        let (mq_big, _) = match run_bft_round(&nodes, &quorum3, 0, ts, mq_big_act) {
            (BftActionOutcome::MintQuote(q), cqc) => (q, cqc),
            other => panic!("expected MintQuote, got {other:?}"),
        };
        let (_, big_hash) = parse_bech32m_for_network(&mq_big.address, Network::Devnet).unwrap();
        let big_deposit = max_mint * 2 + (max_mint / 2);
        let expected_rem = max_mint / 2;
        rpc.credit_confirmed_outputs(vec![Output::new_v2(big_hash, big_deposit)]);
        rpc.mine_empty_blocks(3);
        let big_obs: Vec<DepositObservation> = quorum3
            .iter()
            .flat_map(|&i| nodes[i].collect_local_deposit_observations().unwrap())
            .filter(|o| o.quote_id == mq_big.quote_id)
            .collect();
        assert_eq!(
            big_obs.len(),
            3,
            "all 3 guardians must observe oversized deposit > max_mint_grains"
        );
        assert_eq!(big_obs[0].confirmed_grains, big_deposit);
        let big_txid = big_obs[0].l1_txid;
        let big_ops = big_obs[0].credited_outpoints.clone();
        run_bft_round(
            &nodes,
            &quorum3,
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: mq_big.quote_id.clone(),
                l1_txid: big_txid,
                confirmed_grains: big_deposit,
                confirmations: 3,
                credited_outpoints: big_ops,
                observations: big_obs,
            },
        );

        // Catch up lagging node 3 via `replay_committed_entry`!
        let cur3 = nodes[3].bft_replica_state().unwrap().current_epoch_seq;
        let missed = nodes[0].bft_log_from(cur3 + 1, 32).unwrap();
        assert!(!missed.is_empty());
        for entry in &missed {
            nodes[3]
                .replay_committed_entry(entry)
                .expect("lagging node 3 must replay auto-split ConfirmDeposit cleanly");
        }

        // Verify ALL 4 nodes agree on primary (max_mint) + 2 supplemental quotes (max_mint, max_mint/2),
        // each carrying valid >= M (3) ML-DSA-65 guardian_sigs!
        let mut expected_total = 0u64;
        let p0 = nodes[0].get_mint_quote(&mq_big.quote_id).unwrap();
        assert_eq!(p0.state, MintQuoteState::Paid);
        assert_eq!(p0.credited_grains, max_mint);
        assert_eq!(p0.additional_quote_ids.len(), 2);
        expected_total += p0.credited_grains;

        for &i in &all {
            let pi = nodes[i].get_mint_quote(&mq_big.quote_id).unwrap();
            assert_eq!(pi.credited_grains, max_mint);
            assert_eq!(pi.additional_quote_ids, p0.additional_quote_ids);
            nodes[i].verify_mint_quote_sigs(&pi).unwrap();
            for (idx, sup_id) in pi.additional_quote_ids.iter().enumerate() {
                let sq = nodes[i].get_mint_quote(sup_id).unwrap();
                assert_eq!(sq.state, MintQuoteState::Paid);
                let exp_amt = if idx == 0 { max_mint } else { expected_rem };
                assert_eq!(sq.credited_grains, exp_amt);
                assert_eq!(sq.amount_grains, exp_amt);
                assert!(
                    sq.guardian_sigs.len() >= 3,
                    "node {i} supplemental quote {sup_id} must carry >= 3 guardian_sigs"
                );
                nodes[i].verify_mint_quote_sigs(&sq).unwrap();
                if i == 0 {
                    expected_total += sq.credited_grains;
                }
            }
        }
        assert_eq!(
            expected_total, big_deposit,
            "every single grain of oversized deposit must be credited"
        );

        // Verify secondary expiry indexes track active unpaid counts accurately across transitions.
        for &i in &all {
            assert_eq!(
                nodes[i].storage.count_active_unpaid_deposits(ts).unwrap(),
                0
            );
            assert_eq!(nodes[i].storage.count_active_unpaid_melts(ts).unwrap(), 0);
        }

        // Verify deposits exceeding `max_confirmable_deposit_grains()` are rejected with explicit bounds.
        let over_cap = nodes[0].max_confirmable_deposit_grains() + 1;
        let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
        let leader_gid = nodes[0].expected_leader(next_seq, 0);
        let leader_node = nodes
            .iter()
            .find(|n| n.quorum.local_guardian_id() == Some(leader_gid))
            .unwrap();
        let over_prop = leader_node
            .build_proposal(
                0,
                ts,
                BftAction::ConfirmDeposit {
                    quote_id: mq_big.quote_id.clone(),
                    l1_txid: [0xEE; 32],
                    confirmed_grains: over_cap,
                    confirmations: 3,
                    credited_outpoints: vec![([0xEE; 32], 0)],
                    observations: vec![],
                },
            )
            .unwrap();
        let over_err = leader_node.handle_prepare(&over_prop).unwrap_err();
        assert!(
            over_err
                .to_string()
                .contains("outside allowed auto-split bounds"),
            "expected explicit auto-split bounds error, got {over_err}"
        );
    }
}
