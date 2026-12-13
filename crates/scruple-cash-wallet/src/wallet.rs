//! Full multi-federation SIP-0002 wallet SDK: BIP-39 init & privacy-preserving restore,
//! `$M$-of-$N$` ML-DSA-65 attestation verification, 1,024-leaf subtree caching, write-ahead
//! crash-safe STARK `/v1/swap` & `/v1/melt/xsl`, mandatory swap-on-receipt, cross-tree
//! migration, and post-quantum BLAKE3 + SQIsign HTLCs.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use scruple_cash_core::{
    compute_commitment, compute_htlc_digest, compute_melt_bind_digest_with_refund, compute_note_id,
    compute_nullifier, compute_spend_digest, compute_swap_bind_digest, decrypt_recovery_hint,
    derive_multisig_keypair, derive_note_secret, encrypt_recovery_hint, generate_mnemonic_24,
    mnemonic_to_master_seed, parse_bech32m_for_network, parse_mnemonic_24, sign_message,
    validate_federation_quorum, CheckStateRequest, CompactNote, CustodyMode, FederationInfo,
    Hash32, HintTag, HtlcLock, HtlcWitness, LockAuthorization, LockDescriptor, LockWitness,
    MeltQuote, MeltQuoteRequest, MeltRequest, MeltResponse, MeltSpeed, MeltState, MerklePath,
    MerkleRootResponse, MerkleSubtreeResponse, MintOutputSpec, MintQuote, MintQuoteRequest,
    MintQuoteState, MintRequest, MintResponse, MonotonicCounterTracker, Network, NullifierState,
    P2pkWitness, RestoreRequest, SwapRequest, SwapResponse, TokenV1, TreeState,
    ADDR_VERSION_MULTISIG_SQISIGN_L1, BEARER_LOCK_HASH, DEFAULT_RESTORE_GAP_LIMIT, DUST_FLOOR,
    MAX_CHECKSTATE_BATCH, MAX_RESTORE_BATCH, MAX_SWAP_INPUTS, PK_LEN, SUITE_PQ_STARK_BLAKE3,
    TOKEN_VERSION_V1,
};
use scruple_cash_zk::{
    prove_swap_melt, InputNoteWitness, OutputNoteWitness, SwapMeltPublicInputs, SwapMeltWitness,
};

use crate::attest::{
    verify_and_extract_subtree_path, verify_federation_info, verify_merkle_root_response,
    verify_mint_quote_sigs, verify_mint_response, verify_swap_response,
};
use crate::client::FederationClient;
use crate::error::{WalletError, WalletResult};
use crate::storage::{
    CompletedReceiveRecord, FederationRecord, HtlcSecretRecord, IssuedMintQuoteRef,
    PendingMeltRecord, PendingMintQuoteRecord, PendingOutputNote, PendingReceiveMode,
    PendingReceiveRecord, PendingSendRecord, WalletData, WalletNote, WalletNoteState, WalletStore,
    DEFAULT_SOFT_BALANCE_CAP_GRAINS,
};

/// 1,024-leaf privacy subtree bucket height (`2^10 = 1,024`) per SIP-0002 §6.1 / §8.5.
pub const SUBTREE_BUCKET_HEIGHT: u8 = 10;
pub const SUBTREE_BUCKET_SIZE: u32 = 1u32 << SUBTREE_BUCKET_HEIGHT;

/// Bounded retry attempts when concurrent appends advance `anchor_root` between `merkle_root`
/// and `merkle_subtree` HTTP fetches.
const SUBTREE_SYNC_MAX_ATTEMPTS: usize = 4;

/// Normative privacy padding multiples per SIP-0002 §8.5.
pub const CHECKSTATE_PADDING_MULTIPLE: usize = 32;
pub const RESTORE_PADDING_MULTIPLE: usize = 64;

/// Deterministic SQIsign HD account for user P2PK / HTLC lock keys (distinct from Cold=0 / Hot=1).
pub const USER_LOCK_SQISIGN_ACCOUNT: u32 = 2;

/// Hard client-side safety ceiling on `swap_fee_grains` (0.001 XSL = 100,000 grains) to reject
/// absurd fee-burn spikes even on single-host endpoints (H6).
pub const MAX_REASONABLE_SWAP_FEE_GRAINS: u64 = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReceiveMode {
    Plain,
    HtlcClaim(Hash32),
    Refund,
}

/// Summary of wallet balances across all joined federations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederationBalance {
    pub federation_id: String,
    pub network: Network,
    pub unspent_grains: u64,
    pub pending_send_grains: u64,
    pub pending_melt_grains: u64,
    pub soft_balance_cap_grains: u64,
    pub unspent_note_count: usize,
    pub retired_tree_note_count: usize,
    pub retired_tree_grains: u64,
    pub guardian_urls: Vec<String>,
}

/// Result of a `Wallet::send` operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendResult {
    pub token: String,
    pub amount_grains: u64,
    pub fee_grains: u64,
    pub change_grains: u64,
    pub swap: SwapResponse,
}

/// Result of a `Wallet::melt` submission.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeltSubmission {
    pub quote: MeltQuote,
    pub response: MeltResponse,
    /// Total eCash grains burned (`quote.amount_grains + quote.fee_reserve_grains`).
    pub melt_amount_grains: u64,
    /// Fee reserve included in `melt_amount_grains` (`min_melt_fee_reserve_grains` for Batched,
    /// `2x` for Immediate).
    pub fee_reserve_grains: u64,
    pub change_grains: u64,
}

/// Summary returned by `Wallet::recover_pending`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecoverySummary {
    pub recovered_sends: Vec<SendResult>,
    pub recovered_mints: Vec<String>,
    pub recovered_receives: Vec<String>,
    pub recovered_melts: Vec<String>,
    pub errors: Vec<String>,
}

/// Result of a `Wallet::restore_from_mnemonic` scan across a federation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreSummary {
    pub federation_id: String,
    pub trees_scanned: Vec<u32>,
    pub total_hints_found: usize,
    pub unspent_notes_restored: usize,
    pub restored_balance_grains: u64,
    pub next_counters: BTreeMap<u32, u32>,
}

/// Post-quantum BLAKE3 + SQIsign HTLC invoice generated by a receiver (Bob).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtlcInvoice {
    pub amount_grains: u64,
    pub htlc_digest_hex: String,
    pub receiver_pk_hex: String,
}

/// High-level multi-federation SIP-0002 post-quantum eCash wallet.
pub struct Wallet {
    store: WalletStore,
    data: WalletData,
    master_seed: Zeroizing<[u8; 64]>,
}

impl Wallet {
    /// Initialize a brand-new wallet with a fresh 24-word BIP-39 mnemonic on disk.
    pub fn init(
        wallet_dir: impl AsRef<Path>,
        network: Network,
        passphrase: Option<String>,
        default_soft_cap_grains: Option<u64>,
    ) -> WalletResult<(Self, String)> {
        let store = WalletStore::new(wallet_dir, passphrase);
        if store.exists() {
            return Err(WalletError::Storage(format!(
                "wallet already exists at {}; use open or choose a different --wallet-dir",
                store.path().display()
            )));
        }
        let mnemonic = generate_mnemonic_24()?;
        let phrase = mnemonic.to_string();
        let master_seed = mnemonic_to_master_seed(&mnemonic, "");
        let cap = default_soft_cap_grains.unwrap_or(DEFAULT_SOFT_BALANCE_CAP_GRAINS);
        let data = WalletData::new(network, phrase.clone(), cap);
        store.save(&data)?;
        Ok((
            Self {
                store,
                data,
                master_seed,
            },
            phrase,
        ))
    }

    /// Initialize a new wallet from an existing 24-word BIP-39 mnemonic (before scanning federations).
    pub fn from_mnemonic(
        wallet_dir: impl AsRef<Path>,
        network: Network,
        mnemonic_phrase: &str,
        passphrase: Option<String>,
        default_soft_cap_grains: Option<u64>,
    ) -> WalletResult<Self> {
        let mnemonic = parse_mnemonic_24(mnemonic_phrase)?;
        let normalized = mnemonic.to_string();
        let master_seed = mnemonic_to_master_seed(&mnemonic, "");
        let store = WalletStore::new(wallet_dir, passphrase);
        let cap = default_soft_cap_grains.unwrap_or(DEFAULT_SOFT_BALANCE_CAP_GRAINS);
        let data = WalletData::new(network, normalized, cap);
        store.save(&data)?;
        Ok(Self {
            store,
            data,
            master_seed,
        })
    }

    /// Open an existing persisted wallet and enforce active `--network` match.
    pub fn open(
        wallet_dir: impl AsRef<Path>,
        expected_network: Network,
        passphrase: Option<String>,
    ) -> WalletResult<Self> {
        let store = WalletStore::new(wallet_dir, passphrase);
        let data = store.load()?;
        if data.network != expected_network {
            return Err(WalletError::NetworkMismatch {
                expected: expected_network.to_string(),
                actual: data.network.to_string(),
            });
        }
        let mnemonic = parse_mnemonic_24(&data.mnemonic)?;
        let master_seed = mnemonic_to_master_seed(&mnemonic, "");
        Ok(Self {
            store,
            data,
            master_seed,
        })
    }

    /// Restore a wallet from a 24-word BIP-39 mnemonic across one or more federation URLs using
    /// normative padded/shuffled `/v1/restore` (multiples of 64) and `/v1/checkstate` (multiples
    /// of 32) privacy batches split across guardians, preserving monotonic HD counters
    /// (`max_discovered_counter + 1 + 16`) per SIP-0002 §3.6 & §8.5.
    pub async fn restore_from_mnemonic(
        wallet_dir: impl AsRef<Path>,
        network: Network,
        mnemonic_phrase: &str,
        passphrase: Option<String>,
        federation_urls: &[String],
        gap_limit: Option<u32>,
    ) -> WalletResult<(Self, Vec<RestoreSummary>)> {
        let store = WalletStore::new(&wallet_dir, passphrase.clone());
        let mut wallet = if store.exists() {
            let existing = Self::open(&wallet_dir, network, passphrase)?;
            let parsed = parse_mnemonic_24(mnemonic_phrase)?;
            if existing.data.mnemonic != parsed.to_string() {
                return Err(WalletError::InvalidArgument(
                    "existing wallet-dir has a different mnemonic".into(),
                ));
            }
            existing
        } else {
            Self::from_mnemonic(&wallet_dir, network, mnemonic_phrase, passphrase, None)?
        };

        let gap = gap_limit.unwrap_or(DEFAULT_RESTORE_GAP_LIMIT).max(1);
        let mut summaries = Vec::new();
        for url in federation_urls {
            let info = wallet
                .join_federation(std::slice::from_ref(url), None)
                .await?;
            let summary = wallet.restore_federation(&info.federation_id, gap).await?;
            summaries.push(summary);
        }
        Ok((wallet, summaries))
    }

    pub fn network(&self) -> Network {
        self.data.network
    }

    pub fn mnemonic(&self) -> &str {
        &self.data.mnemonic
    }

    pub fn data(&self) -> &WalletData {
        &self.data
    }

    /// Mutable access to underlying `WalletData` (primarily for advanced tooling / crash tests).
    pub fn data_mut(&mut self) -> &mut WalletData {
        &mut self.data
    }

    /// Return this wallet's deterministic 83-byte SQIsign Level 1 public key for P2PK/HTLC locks.
    pub fn sqisign_keypair(&self) -> ([u8; PK_LEN], Zeroizing<Vec<u8>>) {
        derive_multisig_keypair(&self.master_seed, USER_LOCK_SQISIGN_ACCOUNT, 0)
    }

    pub fn sqisign_pubkey(&self) -> [u8; PK_LEN] {
        self.sqisign_keypair().0
    }

    /// Save current wallet state atomically (`fsync`ed) to disk.
    pub fn save(&self) -> WalletResult<()> {
        self.store.save(&self.data)
    }

    /// Update the configurable per-federation soft balance cap (pocket-change discipline).
    pub fn set_soft_balance_cap(&mut self, fed_id: &Hash32, cap_grains: u64) -> WalletResult<()> {
        let key = hex::encode(fed_id);
        let rec = self
            .data
            .federations
            .get_mut(&key)
            .ok_or_else(|| WalletError::UnknownFederation(key.clone()))?;
        rec.soft_balance_cap_grains = cap_grains;
        self.save()
    }

    /// Return current unspent, pending, and retired-tree balances across all joined federations.
    pub fn balances(&self) -> Vec<FederationBalance> {
        self.data
            .federations
            .iter()
            .map(|(fed_hex, rec)| {
                let retired_ids: BTreeSet<u32> = rec
                    .info
                    .trees
                    .retired_trees
                    .iter()
                    .map(|t| t.tree_id)
                    .collect();
                let mut unspent_grains = 0u64;
                let mut pending_send_grains = 0u64;
                let mut pending_melt_grains = 0u64;
                let mut unspent_note_count = 0usize;
                let mut retired_tree_note_count = 0usize;
                let mut retired_tree_grains = 0u64;
                for n in &self.data.notes {
                    if hex::encode(n.fed_id) != *fed_hex {
                        continue;
                    }
                    match n.state {
                        WalletNoteState::Unspent => {
                            unspent_grains = unspent_grains.saturating_add(n.amount);
                            unspent_note_count += 1;
                            if retired_ids.contains(&n.tree_id) {
                                retired_tree_note_count += 1;
                                retired_tree_grains = retired_tree_grains.saturating_add(n.amount);
                            }
                        }
                        WalletNoteState::PendingSend { .. } => {
                            pending_send_grains = pending_send_grains.saturating_add(n.amount);
                        }
                        WalletNoteState::PendingMelt { .. } => {
                            pending_melt_grains = pending_melt_grains.saturating_add(n.amount);
                        }
                        WalletNoteState::Spent => {}
                    }
                }
                FederationBalance {
                    federation_id: fed_hex.clone(),
                    network: rec.info.network,
                    unspent_grains,
                    pending_send_grains,
                    pending_melt_grains,
                    soft_balance_cap_grains: rec.soft_balance_cap_grains,
                    unspent_note_count,
                    retired_tree_note_count,
                    retired_tree_grains,
                    guardian_urls: rec.guardian_urls.clone(),
                }
            })
            .collect()
    }

    /// Return total unspent balance (grains) on a single joined federation.
    pub fn balance_for_federation(&self, fed_id: &Hash32) -> u64 {
        self.data
            .notes
            .iter()
            .filter(|n| n.fed_id == *fed_id && n.state == WalletNoteState::Unspent)
            .map(|n| n.amount)
            .sum()
    }

    /// Return unspent notes on a federation.
    pub fn unspent_notes(&self, fed_id: &Hash32) -> Vec<WalletNote> {
        self.data
            .notes
            .iter()
            .filter(|n| n.fed_id == *fed_id && n.state == WalletNoteState::Unspent)
            .cloned()
            .collect()
    }

    /// Return a `FederationClient` configured with all `N` failover guardian URLs for `fed_id`.
    pub fn client_for(&self, fed_id: &Hash32) -> WalletResult<FederationClient> {
        let key = hex::encode(fed_id);
        let rec = self
            .data
            .federations
            .get(&key)
            .ok_or(WalletError::UnknownFederation(key))?;
        FederationClient::new(rec.guardian_urls.clone())
    }

    /// Return the highest ML-DSA-65 quorum-attested `epoch_timestamp` persisted for `fed_id` (C9).
    pub fn attested_epoch_timestamp(&self, fed_id: &Hash32) -> WalletResult<u64> {
        let key = hex::encode(fed_id);
        let rec = self
            .data
            .federations
            .get(&key)
            .ok_or(WalletError::UnknownFederation(key))?;
        Ok(rec.last_attested_epoch_timestamp)
    }

    /// Join a federation using one or more bootstrap guardian URLs:
    /// - Fetches `GET /v1/info` with failover,
    /// - Verifies `info.network == self.network`,
    /// - Enforces strict BFT quorum-intersection `3M > 2N` (`validate_federation_quorum`),
    /// - Validates guardian descriptors (`validate_guardian_descriptors`) & `compute_federation_id`,
    /// - When `N > 1`, cross-checks `/v1/info` and `compute_federation_id` across `>= M` distinct guardians,
    /// - Fetches `GET /v1/merkle/root/{active_tree_id}` across `>= N - M + 1` distinct guardians,
    ///   verifies `$M$-of-$N$` ML-DSA-65 attestation & `state == Active`, and persists monotonic
    ///   `(last_attested_epoch_id, last_attested_epoch_timestamp)`,
    /// - Registers all `N` guardian URLs and soft balance cap.
    pub async fn join_federation(
        &mut self,
        bootstrap_urls: &[String],
        soft_balance_cap_grains: Option<u64>,
    ) -> WalletResult<FederationInfo> {
        let bootstrap_client = FederationClient::new(bootstrap_urls.to_vec())?;
        let mut reachable_bootstrap_urls = Vec::new();
        let mut initial_info: Option<FederationInfo> = None;
        let mut last_err: Option<WalletError> = None;

        for idx in 0..bootstrap_client.urls().len() {
            match bootstrap_client.info_at(idx).await {
                Ok(cand) => {
                    if cand.network != self.data.network {
                        return Err(WalletError::NetworkMismatch {
                            expected: self.data.network.to_string(),
                            actual: cand.network.to_string(),
                        });
                    }
                    validate_federation_quorum(
                        cand.custody.mode,
                        cand.custody.threshold,
                        cand.custody.guardians_total,
                    )
                    .map_err(|e| WalletError::InvalidFederation(e.to_string()))?;
                    verify_federation_info(&cand)?;
                    if let Some(ref first) = initial_info {
                        if cand.federation_id != first.federation_id {
                            return Err(WalletError::InvalidFederation(format!(
                                "bootstrap URLs disagree on federation_id: {} vs {}",
                                hex::encode(first.federation_id),
                                hex::encode(cand.federation_id)
                            )));
                        }
                    } else {
                        initial_info = Some(cand);
                    }
                    reachable_bootstrap_urls.push(bootstrap_client.urls()[idx].clone());
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }

        let mut info = initial_info.ok_or_else(|| {
            last_err.unwrap_or_else(|| {
                WalletError::Transport("no reachable bootstrap guardian URLs".into())
            })
        })?;

        let mut urls = Vec::new();
        let mut seen = BTreeSet::new();
        for u in reachable_bootstrap_urls
            .iter()
            .chain(info.custody.guardians.iter().map(|g| &g.url))
        {
            let clean = u.trim().trim_end_matches('/').to_string();
            if !clean.is_empty() && seen.insert(clean.clone()) {
                urls.push(clean);
            }
        }

        let fed_client = FederationClient::new(urls.clone())?;
        if urls.len() > 1 {
            info = self
                .fetch_quorum_verified_info(&fed_client, Some(&info.federation_id))
                .await?;
        }

        let root_resp = fetch_attested_latest_root_with_client(&fed_client, &info).await?;
        info.epoch_id = root_resp.epoch_id;
        info.epoch_timestamp = root_resp.epoch_timestamp;

        let fed_key = hex::encode(info.federation_id);
        let (existing_cap, existing_subtrees, prev_epoch_id, prev_epoch_ts) = self
            .data
            .federations
            .get(&fed_key)
            .map(|r| {
                (
                    Some(r.soft_balance_cap_grains),
                    r.cached_subtrees.clone(),
                    r.last_attested_epoch_id,
                    r.last_attested_epoch_timestamp,
                )
            })
            .unwrap_or((None, BTreeMap::new(), 0, 0));

        if root_resp.epoch_id < prev_epoch_id || root_resp.epoch_timestamp < prev_epoch_ts {
            return Err(WalletError::InvalidAttestation(format!(
                "attested root regression on join: got (epoch_id={}, ts={}) < persisted (epoch_id={}, ts={})",
                root_resp.epoch_id, root_resp.epoch_timestamp, prev_epoch_id, prev_epoch_ts
            )));
        }

        let cap = soft_balance_cap_grains
            .or(existing_cap)
            .unwrap_or(self.data.default_soft_balance_cap_grains);

        self.data.federations.insert(
            fed_key,
            FederationRecord {
                info: info.clone(),
                guardian_urls: urls,
                soft_balance_cap_grains: cap,
                cached_subtrees: existing_subtrees,
                last_attested_epoch_id: root_resp.epoch_id,
                last_attested_epoch_timestamp: root_resp.epoch_timestamp,
            },
        );
        self.save()?;
        Ok(info)
    }

    /// Query `GET /v1/merkle/root/{active_tree_id}` across `>= (N - M + 1)` distinct guardians
    /// (up to `M`), verify `$M$-of-$N$` ML-DSA-65 signatures and `state == Active`, select the
    /// maximum `(epoch_id, epoch_timestamp)`, and enforce monotonic persistence in `FederationRecord`
    /// to prevent stale-root replay and unattested timestamp spoofing (C9).
    pub async fn fetch_attested_latest_root(
        &mut self,
        fed_id: &Hash32,
        info: &FederationInfo,
    ) -> WalletResult<MerkleRootResponse> {
        let client = self.client_for(fed_id)?;
        let best = fetch_attested_latest_root_with_client(&client, info).await?;

        let fed_key = hex::encode(fed_id);
        let rec = self
            .data
            .federations
            .get_mut(&fed_key)
            .ok_or_else(|| WalletError::UnknownFederation(fed_key.clone()))?;
        if best.epoch_id < rec.last_attested_epoch_id
            || best.epoch_timestamp < rec.last_attested_epoch_timestamp
        {
            return Err(WalletError::InvalidAttestation(format!(
                "attested root regression: got (epoch_id={}, ts={}) < persisted (epoch_id={}, ts={})",
                best.epoch_id,
                best.epoch_timestamp,
                rec.last_attested_epoch_id,
                rec.last_attested_epoch_timestamp
            )));
        }
        rec.last_attested_epoch_id = best.epoch_id;
        rec.last_attested_epoch_timestamp = best.epoch_timestamp;
        Ok(best)
    }

    async fn fetch_quorum_verified_info(
        &self,
        client: &FederationClient,
        expected_fed_id: Option<&Hash32>,
    ) -> WalletResult<FederationInfo> {
        let n_urls = client.urls().len();
        if n_urls == 1 {
            let info = client.info_at(0).await?;
            self.validate_single_info(&info, expected_fed_id)?;
            return Ok(info);
        }

        let mut set = tokio::task::JoinSet::new();
        for idx in 0..n_urls {
            let c = client.clone();
            set.spawn(async move { (idx, c.info_at(idx).await) });
        }

        let mut valid_infos: Vec<FederationInfo> = Vec::new();
        let mut last_err: Option<WalletError> = None;
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok((_idx, Ok(info))) => {
                    if let Err(e) = self.validate_single_info(&info, expected_fed_id) {
                        last_err = Some(e);
                        continue;
                    }
                    valid_infos.push(info);
                }
                Ok((_idx, Err(e))) => {
                    last_err = Some(e);
                }
                Err(e) => {
                    last_err = Some(WalletError::Transport(format!("info task join error: {e}")));
                }
            }
        }

        if valid_infos.is_empty() {
            return Err(last_err.unwrap_or_else(|| {
                WalletError::Transport("all guardians failed /v1/info quorum query".into())
            }));
        }

        // Group by federation_id and find a federation_id with >= M agreeing distinct guardians.
        let mut by_fed: BTreeMap<Hash32, Vec<FederationInfo>> = BTreeMap::new();
        for info in valid_infos {
            by_fed.entry(info.federation_id).or_default().push(info);
        }

        let mut winning_group: Option<Vec<FederationInfo>> = None;
        for group in by_fed.into_values() {
            let threshold = group[0].custody.threshold as usize;
            if group.len() >= threshold {
                winning_group = Some(group);
                break;
            }
        }
        let group = winning_group.ok_or_else(|| {
            WalletError::InvalidResponse(
                "insufficient distinct guardians agreeing on /v1/info (< threshold M)".into(),
            )
        })?;

        let threshold = group[0].custody.threshold as usize;

        // H6: Quorum-verify fee policy across >= M distinct guardians!
        let mut fee_counts: BTreeMap<(u64, u64), usize> = BTreeMap::new();
        for info in &group {
            *fee_counts
                .entry((
                    info.fees.swap_fee_grains,
                    info.fees.min_melt_fee_reserve_grains,
                ))
                .or_insert(0) += 1;
        }
        let agreed_fees = fee_counts
            .into_iter()
            .find(|(_, count)| *count >= threshold)
            .map(|((swap_fee, min_melt), _)| scruple_cash_core::FeePolicy {
                swap_fee_grains: swap_fee,
                min_melt_fee_reserve_grains: min_melt,
            })
            .ok_or_else(|| {
                WalletError::InvalidResponse(
                    "guardians disagree on /v1/info fee schedule (< threshold M agreement)".into(),
                )
            })?;

        // Pick quorum-agreed active_tree_id (preferring highest active_tree_id with >= M agreement,
        // falling back to max active_tree_id among agreeing guardians during rotation).
        let mut tree_counts: BTreeMap<u32, usize> = BTreeMap::new();
        for info in &group {
            *tree_counts.entry(info.trees.active_tree_id).or_insert(0) += 1;
        }
        let chosen_active_tree = tree_counts
            .iter()
            .filter(|(_, &c)| c >= threshold)
            .map(|(&tid, _)| tid)
            .max()
            .unwrap_or_else(|| {
                group
                    .iter()
                    .map(|i| i.trees.active_tree_id)
                    .max()
                    .unwrap_or(0)
            });

        let mut chosen = group
            .into_iter()
            .find(|i| i.trees.active_tree_id == chosen_active_tree && i.fees == agreed_fees)
            .unwrap_or_else(|| unreachable!("at least one info matches agreed fees"));
        chosen.fees = agreed_fees;
        Ok(chosen)
    }

    fn validate_single_info(
        &self,
        info: &FederationInfo,
        expected_fed_id: Option<&Hash32>,
    ) -> WalletResult<()> {
        if info.network != self.data.network {
            return Err(WalletError::NetworkMismatch {
                expected: self.data.network.to_string(),
                actual: info.network.to_string(),
            });
        }
        validate_federation_quorum(
            info.custody.mode,
            info.custody.threshold,
            info.custody.guardians_total,
        )
        .map_err(|e| WalletError::InvalidFederation(e.to_string()))?;
        verify_federation_info(info)?;
        if let Some(expected) = expected_fed_id {
            if info.federation_id != *expected {
                return Err(WalletError::InvalidFederation(
                    "gateway returned a different federation_id".into(),
                ));
            }
        }
        Ok(())
    }

    /// Refresh `/v1/info` (quorum-verified fees when `N > 1`) and verify the active tree's
    /// `$M$-of-$N$` ML-DSA-65 root attestation across `>= N - M + 1` guardians, replacing
    /// unattested `info.epoch_timestamp` with the monotonically persisted attested timestamp (C9).
    pub async fn sync_federation(&mut self, fed_id: &Hash32) -> WalletResult<FederationInfo> {
        let client = self.client_for(fed_id)?;
        let mut info = self
            .fetch_quorum_verified_info(&client, Some(fed_id))
            .await?;
        let root_resp = self.fetch_attested_latest_root(fed_id, &info).await?;

        // C9: NEVER trust unattested `info.epoch_timestamp` — overwrite with ML-DSA-65 attested values!
        info.epoch_id = root_resp.epoch_id;
        info.epoch_timestamp = root_resp.epoch_timestamp;

        let fed_key = hex::encode(fed_id);
        if let Some(rec) = self.data.federations.get_mut(&fed_key) {
            rec.info = info.clone();
        }
        self.save()?;
        Ok(info)
    }

    fn enforce_soft_cap(&self, fed_id: &Hash32, incoming_grains: u64) -> WalletResult<()> {
        let key = hex::encode(fed_id);
        let rec = self
            .data
            .federations
            .get(&key)
            .ok_or_else(|| WalletError::UnknownFederation(key.clone()))?;
        let current = self.balance_for_federation(fed_id);
        if current.saturating_add(incoming_grains) > rec.soft_balance_cap_grains {
            return Err(WalletError::SoftBalanceCapExceeded {
                fed_id: key,
                current_grains: current,
                incoming_grains,
                cap_grains: rec.soft_balance_cap_grains,
            });
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Minting (Scruple L1 -> eCash)
    // -----------------------------------------------------------------------

    /// Request an L1 `xsl2:` deposit quote from `fed_id`, enforcing soft balance cap, network,
    /// v2 multisig address version in federated mode, and `>= M` guardian quorum cross-check (C7).
    pub async fn mint_quote(
        &mut self,
        fed_id: &Hash32,
        amount_grains: u64,
    ) -> WalletResult<MintQuote> {
        if amount_grains < DUST_FLOOR {
            return Err(WalletError::InvalidArgument(format!(
                "mint amount {amount_grains} below DUST_FLOOR ({DUST_FLOOR})"
            )));
        }
        self.enforce_soft_cap(fed_id, amount_grains)?;
        let fed_key = hex::encode(fed_id);
        let rec_info = self
            .data
            .federations
            .get(&fed_key)
            .ok_or_else(|| WalletError::UnknownFederation(fed_key.clone()))?
            .info
            .clone();
        let client = self.client_for(fed_id)?;
        let quote = client
            .create_mint_quote(&MintQuoteRequest { amount_grains })
            .await?;

        let (addr_ver, _addr_hash) = parse_bech32m_for_network(&quote.address, self.data.network)?;
        if rec_info.custody.mode == CustodyMode::FederatedXsl2Tiered
            && addr_ver != ADDR_VERSION_MULTISIG_SQISIGN_L1
        {
            return Err(WalletError::InvalidResponse(format!(
                "mint quote address version {addr_ver} is not v2 multisig (expected ADDR_VERSION_MULTISIG_SQISIGN_L1={ADDR_VERSION_MULTISIG_SQISIGN_L1}) for FederatedXsl2Tiered custody"
            )));
        }
        if quote.amount_grains != amount_grains {
            return Err(WalletError::InvalidResponse(format!(
                "mint quote amount_grains {} does not match requested {amount_grains}",
                quote.amount_grains
            )));
        }

        // C7: Verify >= M distinct valid ML-DSA-65 guardian signatures over
        // (fed_id, quote_id, address, amount_grains, expiry_unix) before accepting the deposit address.
        verify_mint_quote_sigs(&rec_info, &quote)?;

        if client.urls().len() > 1 {
            let threshold = rec_info.custody.threshold as usize;
            let mut matched_quorum = false;
            const RETRY_BACKOFFS_MS: [u64; 3] = [100, 250, 500];
            for attempt in 0..=RETRY_BACKOFFS_MS.len() {
                if attempt > 0 {
                    tokio::time::sleep(Duration::from_millis(RETRY_BACKOFFS_MS[attempt - 1])).await;
                }
                let mut set = tokio::task::JoinSet::new();
                for idx in 0..client.urls().len() {
                    let c = client.clone();
                    let qid = quote.quote_id.clone();
                    set.spawn(async move { c.get_mint_quote_at(&qid, idx).await });
                }
                let mut agree_count = 0usize;
                while let Some(joined) = set.join_next().await {
                    if let Ok(Ok(q_i)) = joined {
                        if q_i.quote_id == quote.quote_id
                            && q_i.address == quote.address
                            && q_i.amount_grains == quote.amount_grains
                            && q_i.expiry_unix == quote.expiry_unix
                            && verify_mint_quote_sigs(&rec_info, &q_i).is_ok()
                        {
                            agree_count += 1;
                            if agree_count >= threshold {
                                matched_quorum = true;
                                break;
                            }
                        }
                    }
                }
                if matched_quorum {
                    break;
                }
            }
            if !matched_quorum {
                return Err(WalletError::InvalidResponse(format!(
                    "mint quote {} failed >= M ({threshold}) distinct guardian cross-check on (quote_id, address, amount_grains, expiry_unix) with valid ML-DSA-65 signatures",
                    quote.quote_id
                )));
            }
        }

        self.data.pending_mint_quotes.insert(
            quote.quote_id.clone(),
            PendingMintQuoteRecord {
                fed_id: *fed_id,
                quote: quote.clone(),
                allocated_counter: None,
            },
        );
        self.save()?;
        Ok(quote)
    }

    /// Read-only quorum fetch & ML-DSA-65 signature verification for a mint quote (without mutating
    /// `pending_mint_quotes` or rewriting `wallet.json`).
    async fn fetch_mint_quote_quorum(
        &self,
        fed_id: &Hash32,
        quote_id: &str,
    ) -> WalletResult<MintQuote> {
        let fed_key = hex::encode(fed_id);
        let rec_info = self
            .data
            .federations
            .get(&fed_key)
            .ok_or_else(|| WalletError::UnknownFederation(fed_key.clone()))?
            .info
            .clone();
        let client = self.client_for(fed_id)?;
        if client.urls().len() == 1 {
            let q = client.get_mint_quote_at(quote_id, 0).await?;
            if q.quote_id != quote_id {
                return Err(WalletError::InvalidResponse(format!(
                    "poll_mint_quote returned quote_id {:?}, expected {quote_id:?}",
                    q.quote_id
                )));
            }
            verify_mint_quote_sigs(&rec_info, &q)?;
            Ok(q)
        } else {
            let mut set = tokio::task::JoinSet::new();
            for idx in 0..client.urls().len() {
                let c = client.clone();
                let qid = quote_id.to_string();
                set.spawn(async move { c.get_mint_quote_at(&qid, idx).await });
            }

            let mut best_quote: Option<MintQuote> = None;
            let mut last_err: Option<WalletError> = None;
            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok(Ok(q)) => {
                        if q.quote_id != quote_id {
                            last_err = Some(WalletError::InvalidResponse(format!(
                                "poll_mint_quote returned quote_id {:?}, expected {quote_id:?}",
                                q.quote_id
                            )));
                            continue;
                        }
                        if let Err(e) = verify_mint_quote_sigs(&rec_info, &q) {
                            last_err = Some(e);
                            continue;
                        }
                        let is_better = match &best_quote {
                            None => true,
                            Some(cur) => {
                                (
                                    mint_quote_state_rank(q.state),
                                    q.confirmations,
                                    q.credited_grains,
                                    q.additional_quote_ids.len(),
                                ) > (
                                    mint_quote_state_rank(cur.state),
                                    cur.confirmations,
                                    cur.credited_grains,
                                    cur.additional_quote_ids.len(),
                                )
                            }
                        };
                        if is_better {
                            best_quote = Some(q);
                        }
                    }
                    Ok(Err(e)) => {
                        last_err = Some(e);
                    }
                    Err(e) => {
                        last_err = Some(WalletError::Transport(format!(
                            "poll_mint_quote task join error: {e}"
                        )));
                    }
                }
            }

            best_quote.ok_or_else(|| {
                last_err.unwrap_or_else(|| {
                    WalletError::Transport(format!(
                        "no guardian returned a valid attested mint quote for {quote_id}"
                    ))
                })
            })
        }
    }

    /// Poll the status of an existing L1 deposit quote, verifying its `$M$-of-$N$` ML-DSA-65
    /// guardian attestation signatures (C7).
    pub async fn poll_mint_quote(
        &mut self,
        fed_id: &Hash32,
        quote_id: &str,
    ) -> WalletResult<MintQuote> {
        let quote = self.fetch_mint_quote_quorum(fed_id, quote_id).await?;
        let existing_counter = self
            .data
            .pending_mint_quotes
            .get(&quote.quote_id)
            .and_then(|r| r.allocated_counter);
        self.data.pending_mint_quotes.insert(
            quote.quote_id.clone(),
            PendingMintQuoteRecord {
                fed_id: *fed_id,
                quote: quote.clone(),
                allocated_counter: existing_counter,
            },
        );
        self.save()?;
        Ok(quote)
    }

    /// Mint eCash notes for a `PAID` (or already-`ISSUED` retry after lost HTTP response!)
    /// deposit quote, automatically following `additional_quote_ids` when the primary quote is
    /// already `ISSUED` and a top-up / auto-split supplemental quote is `PAID`.
    pub async fn mint(
        &mut self,
        fed_id: &Hash32,
        quote_id: &str,
    ) -> WalletResult<(WalletNote, MintResponse)> {
        let quote = self.poll_mint_quote(fed_id, quote_id).await?;
        let has_allocated = self
            .data
            .pending_mint_quotes
            .get(quote_id)
            .and_then(|r| r.allocated_counter)
            .is_some();

        if quote.state == MintQuoteState::Issued && !has_allocated {
            if let Some(sup) = self
                .find_mintable_supplemental_quote(fed_id, &quote.additional_quote_ids)
                .await
            {
                return self.mint_exact_with_quote(fed_id, sup).await;
            }
            return Err(WalletError::InvalidArgument(format!(
                "mint quote {quote_id} is already Issued and has no PAID supplemental quotes"
            )));
        }

        self.mint_exact_with_quote(fed_id, quote).await
    }

    async fn find_mintable_supplemental_quote(
        &self,
        fed_id: &Hash32,
        additional_quote_ids: &[String],
    ) -> Option<MintQuote> {
        for sup_id in additional_quote_ids {
            // Skip transient 404s, under-attested pre-commit supplementals, or bogus IDs advertised
            // by a lagging/faulty guardian rather than aborting discovery outright.
            let Ok(sup) = self.fetch_mint_quote_quorum(fed_id, sup_id).await else {
                continue;
            };
            let sup_has_allocated = self
                .data
                .pending_mint_quotes
                .get(sup_id)
                .and_then(|r| r.allocated_counter)
                .is_some();
            if sup.state == MintQuoteState::Paid
                || (sup.state == MintQuoteState::Issued && sup_has_allocated)
            {
                return Some(sup);
            }
        }
        None
    }

    async fn mint_exact_with_quote(
        &mut self,
        fed_id: &Hash32,
        quote: MintQuote,
    ) -> WalletResult<(WalletNote, MintResponse)> {
        let quote_id = quote.quote_id.as_str();
        let has_allocated = self
            .data
            .pending_mint_quotes
            .get(quote_id)
            .and_then(|r| r.allocated_counter)
            .is_some();

        // Allow `Issued` when we already persisted an `allocated_counter` so a lost HTTP response
        // cleanly recovers the cached `MintResponse` via idempotent retry!
        if quote.state != MintQuoteState::Paid
            && !(quote.state == MintQuoteState::Issued && has_allocated)
        {
            return Err(WalletError::InvalidArgument(format!(
                "mint quote {quote_id} is {:?}, expected PAID",
                quote.state
            )));
        }
        let credited = quote.credited_grains;
        if quote.state == MintQuoteState::Paid {
            self.enforce_soft_cap(fed_id, credited)?;
        }

        let info = self.sync_federation(fed_id).await?;
        let client = self.client_for(fed_id)?;

        // Reuse previously allocated `(tree_id, counter)` for this quote_id on retry (idempotent mint!),
        // or allocate & persist a fresh monotonic counter BEFORE submitting.
        let (mut tree_id, mut counter) = match self
            .data
            .pending_mint_quotes
            .get(quote_id)
            .and_then(|r| r.allocated_counter)
        {
            Some((prev_tree, prev_counter)) => (prev_tree, prev_counter),
            None => {
                let tid = info.trees.active_tree_id;
                let c = self.data.counters.allocate_next(fed_id, tid)?;
                self.data
                    .pending_mint_quotes
                    .entry(quote_id.to_string())
                    .and_modify(|pq| {
                        pq.quote = quote.clone();
                        pq.allocated_counter = Some((tid, c));
                    })
                    .or_insert_with(|| PendingMintQuoteRecord {
                        fed_id: *fed_id,
                        quote: quote.clone(),
                        allocated_counter: Some((tid, c)),
                    });
                self.save()?;
                (tid, c)
            }
        };

        let mut secret = derive_note_secret(&self.master_seed, fed_id, tree_id, counter);
        let mut note_id = compute_note_id(&secret);
        let mut hint = encrypt_recovery_hint(&secret, credited, &BEARER_LOCK_HASH)?;
        let req = MintRequest {
            quote_id: quote_id.to_string(),
            tree_id,
            outputs: vec![MintOutputSpec {
                amount: credited,
                lock_hash: BEARER_LOCK_HASH,
                note_id,
                recovery_hint: Some(hint),
            }],
        };

        let resp = match client.mint(&req).await {
            Ok(r) => r,
            Err(err)
                if tree_id != info.trees.active_tree_id && is_tree_rotation_rejection(&err) =>
            {
                // H6: Original attempt never committed before tree rotation — re-allocate on new
                // `active_tree_id`, persist, and retry cleanly!
                tree_id = info.trees.active_tree_id;
                counter = self.data.counters.allocate_next(fed_id, tree_id)?;
                self.data
                    .pending_mint_quotes
                    .entry(quote_id.to_string())
                    .and_modify(|pq| {
                        pq.quote = quote.clone();
                        pq.allocated_counter = Some((tree_id, counter));
                    })
                    .or_insert_with(|| PendingMintQuoteRecord {
                        fed_id: *fed_id,
                        quote: quote.clone(),
                        allocated_counter: Some((tree_id, counter)),
                    });
                self.save()?;
                secret = derive_note_secret(&self.master_seed, fed_id, tree_id, counter);
                note_id = compute_note_id(&secret);
                hint = encrypt_recovery_hint(&secret, credited, &BEARER_LOCK_HASH)?;
                let retry_req = MintRequest {
                    quote_id: quote_id.to_string(),
                    tree_id,
                    outputs: vec![MintOutputSpec {
                        amount: credited,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id,
                        recovery_hint: Some(hint),
                    }],
                };
                client.mint(&retry_req).await?
            }
            Err(err) => return Err(err),
        };

        verify_mint_response(&info, &resp, 1)?;
        let leaf_index = *resp.leaf_indices.first().ok_or_else(|| {
            WalletError::InvalidResponse("mint response missing leaf_index".into())
        })?;

        let cm = compute_commitment(fed_id, tree_id, credited, &BEARER_LOCK_HASH, &note_id)?;
        let (path, anchor_root) = self
            .fetch_verified_path_via_subtree(fed_id, tree_id, leaf_index, &cm)
            .await?;

        // Avoid duplicate note insertion if recovering an already-persisted mint.
        if let Some(existing) = self
            .data
            .notes
            .iter()
            .find(|n| n.fed_id == *fed_id && n.tree_id == tree_id && n.leaf_index == leaf_index)
        {
            let note = existing.clone();
            self.data.pending_mint_quotes.remove(quote_id);
            self.save()?;
            return Ok((note, resp));
        }

        let note = WalletNote {
            id: self.data.allocate_local_id("note"),
            fed_id: *fed_id,
            tree_id,
            leaf_index,
            amount: credited,
            lock_hash: BEARER_LOCK_HASH,
            lock_desc: None,
            secret: *secret,
            hd_counter: Some(counter),
            state: WalletNoteState::Unspent,
            cached_path: Some(path),
            cached_anchor_root: Some(anchor_root),
        };
        self.data.notes.push(note.clone());
        self.data.pending_mint_quotes.remove(quote_id);
        if !quote_id.contains("_ext_") {
            const MAX_RECENT_ISSUED_QUOTES: usize = 64;
            self.data.recent_issued_mint_quotes.insert(
                quote_id.to_string(),
                IssuedMintQuoteRef {
                    fed_id: *fed_id,
                    monitor_until_unix: quote.monitor_until_unix,
                },
            );
            while self.data.recent_issued_mint_quotes.len() > MAX_RECENT_ISSUED_QUOTES {
                let oldest = self
                    .data
                    .recent_issued_mint_quotes
                    .iter()
                    .min_by_key(|(_, v)| v.monitor_until_unix)
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest {
                    self.data.recent_issued_mint_quotes.remove(&k);
                } else {
                    break;
                }
            }
        }
        self.save()?;
        Ok((note, resp))
    }

    /// Poll a mint quote until it transitions to `PAID` (or an already-`ISSUED` quote surfaces a
    /// `PAID` supplemental quote in `additional_quote_ids`), up to `timeout`, then mint immediately.
    pub async fn mint_wait(
        &mut self,
        fed_id: &Hash32,
        quote_id: &str,
        poll_interval: Duration,
        timeout: Duration,
    ) -> WalletResult<(WalletNote, MintResponse)> {
        let start = Instant::now();
        loop {
            let q = self.poll_mint_quote(fed_id, quote_id).await?;
            match q.state {
                MintQuoteState::Paid => return self.mint_exact_with_quote(fed_id, q).await,
                MintQuoteState::Issued => {
                    let has_allocated = self
                        .data
                        .pending_mint_quotes
                        .get(quote_id)
                        .and_then(|r| r.allocated_counter)
                        .is_some();
                    if has_allocated {
                        return self.mint_exact_with_quote(fed_id, q).await;
                    }
                    if let Some(sup) = self
                        .find_mintable_supplemental_quote(fed_id, &q.additional_quote_ids)
                        .await
                    {
                        return self.mint_exact_with_quote(fed_id, sup).await;
                    }
                    if start.elapsed() >= timeout {
                        return Err(WalletError::Timeout(format!(
                            "mint quote {quote_id} still {:?} (no PAID supplemental quotes) after {:?}",
                            q.state, timeout
                        )));
                    }
                    tokio::time::sleep(poll_interval).await;
                }
                MintQuoteState::Expired | MintQuoteState::DoubleSpendDetected => {
                    return Err(WalletError::InvalidArgument(format!(
                        "mint quote {quote_id} entered terminal state {:?}",
                        q.state
                    )));
                }
                _ => {
                    if start.elapsed() >= timeout {
                        return Err(WalletError::Timeout(format!(
                            "mint quote {quote_id} still {:?} after {:?}",
                            q.state, timeout
                        )));
                    }
                    tokio::time::sleep(poll_interval).await;
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Privacy Subtree Sync Helper (§6.1 / §8.5, bounded retry on concurrent append)
    // -----------------------------------------------------------------------

    /// Fetch and verify a note's depth-28 `MerklePath` via the 1,024-leaf privacy subtree bucket
    /// endpoint (`GET /v1/merkle/subtree/{tree_id}/{bucket_index}`), retrying up to 4 times on
    /// concurrent-append `anchor_root` shifts and caching the subtree locally.
    pub async fn fetch_verified_path_via_subtree(
        &mut self,
        fed_id: &Hash32,
        tree_id: u32,
        leaf_index: u32,
        expected_cm: &Hash32,
    ) -> WalletResult<(MerklePath, Hash32)> {
        self.fetch_verified_path_via_subtree_preferring(
            fed_id,
            tree_id,
            leaf_index,
            expected_cm,
            None,
        )
        .await
    }

    /// Like [`Self::fetch_verified_path_via_subtree`], preferring `preferred_guardian` on the
    /// first attempt so post-swap / post-mint verification reads directly from the guardian that
    /// committed the epoch instead of hitting a lagging follower (#5).
    async fn fetch_verified_path_via_subtree_preferring(
        &mut self,
        fed_id: &Hash32,
        tree_id: u32,
        leaf_index: u32,
        expected_cm: &Hash32,
        preferred_guardian: Option<usize>,
    ) -> WalletResult<(MerklePath, Hash32)> {
        let client = self.client_for(fed_id)?;
        let fed_key = hex::encode(fed_id);
        let info = self
            .data
            .federations
            .get(&fed_key)
            .ok_or_else(|| WalletError::UnknownFederation(fed_key.clone()))?
            .info
            .clone();

        let bucket_index = leaf_index / SUBTREE_BUCKET_SIZE;
        let sub_key = FederationRecord::subtree_key(tree_id, bucket_index);
        let mut last_err = None;

        for attempt in 0..SUBTREE_SYNC_MAX_ATTEMPTS {
            let pref = if attempt == 0 {
                preferred_guardian
            } else {
                None
            };
            let mut root_resp = client.merkle_root_preferring(tree_id, pref).await?;
            verify_merkle_root_response(&info, &root_resp)?;

            let cached = self
                .data
                .federations
                .get(&fed_key)
                .and_then(|r| r.cached_subtrees.get(&sub_key))
                .filter(|s| s.anchor_root == root_resp.anchor_root)
                .cloned();

            let subtree = match cached {
                Some(s) => s,
                None => {
                    let fresh = client
                        .merkle_subtree_preferring(tree_id, bucket_index, pref)
                        .await?;
                    if fresh.anchor_root != root_resp.anchor_root {
                        root_resp = client.merkle_root_preferring(tree_id, pref).await?;
                        verify_merkle_root_response(&info, &root_resp)?;
                    }
                    if fresh.anchor_root == root_resp.anchor_root {
                        if let Some(rec) = self.data.federations.get_mut(&fed_key) {
                            rec.cached_subtrees.insert(sub_key.clone(), fresh.clone());
                        }
                    }
                    fresh
                }
            };

            match verify_and_extract_subtree_path(
                &info,
                &subtree,
                Some(&root_resp),
                leaf_index,
                expected_cm,
            ) {
                Ok(path) => return Ok((path, subtree.anchor_root)),
                Err(err @ WalletError::InvalidSubtree(_)) => {
                    last_err = Some(err);
                }
                Err(err) => return Err(err),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            WalletError::InvalidSubtree("failed to synchronize matching Merkle subtree".into())
        }))
    }

    // -----------------------------------------------------------------------
    // Sending (Write-Ahead Crash-Safe Real STARK `/v1/swap` -> `scashA...`)
    // -----------------------------------------------------------------------

    /// Send an exact `amount_grains` bearer note on `fed_id`, persisting a write-ahead
    /// `PendingSendRecord` BEFORE proving/broadcasting, building a real STARK `/v1/swap` proof,
    /// attaching an encrypted recovery hint for sender change, and encoding `scashA...` with
    /// 4-byte BLAKE3 checksum.
    pub async fn send(
        &mut self,
        fed_id: &Hash32,
        amount_grains: u64,
        memo: &str,
    ) -> WalletResult<SendResult> {
        self.send_with_lock(fed_id, amount_grains, memo, None).await
    }

    /// Send an exact `amount_grains` note with an optional conditional P2PK or HTLC lock descriptor.
    pub async fn send_with_lock(
        &mut self,
        fed_id: &Hash32,
        amount_grains: u64,
        memo: &str,
        lock_descriptor: Option<LockDescriptor>,
    ) -> WalletResult<SendResult> {
        if amount_grains == 0 {
            return Err(WalletError::InvalidArgument(
                "send amount must be >= 1 grain".into(),
            ));
        }
        // M13: reconcile stale local spent/pending note states before coin selection!
        self.sync_note_states(fed_id).await?;

        let info = self.sync_federation(fed_id).await?;
        let swap_fee = info.fees.swap_fee_grains;
        if swap_fee > MAX_REASONABLE_SWAP_FEE_GRAINS {
            return Err(WalletError::InvalidResponse(format!(
                "swap_fee_grains {swap_fee} exceeds client safety ceiling {MAX_REASONABLE_SWAP_FEE_GRAINS}"
            )));
        }
        if amount_grains <= swap_fee {
            return Err(WalletError::InvalidArgument(format!(
                "send amount {amount_grains} grains must exceed swap fee ({swap_fee} grains) so the recipient can claim the token"
            )));
        }
        let needed = amount_grains
            .checked_add(swap_fee)
            .ok_or_else(|| WalletError::InvalidArgument("send amount overflow".into()))?;

        let selected = self.select_unspent_bearer_notes(fed_id, needed, &info)?;
        let in_tree_id = selected[0].tree_id;
        let out_tree_id = info.trees.active_tree_id;
        let total_in: u64 = selected.iter().map(|n| n.amount).sum();
        if swap_fee >= total_in {
            return Err(WalletError::InvalidResponse(format!(
                "swap_fee_grains {swap_fee} >= total input grains {total_in}"
            )));
        }
        let change_grains = total_in - needed;

        let mut input_nullifiers = Vec::with_capacity(selected.len());
        let mut input_note_ids = Vec::with_capacity(selected.len());
        for n in &selected {
            input_nullifiers.push(n.nullifier()?);
            input_note_ids.push(n.id.clone());
        }

        // Build outputs: put sender's HD change note FIRST (index 0) so `recovery_hints[0]`
        // aligns cleanly with `leaf_indices[0]` in `FederationEngine::swap`!
        let mut out_commitments = Vec::new();
        let mut recovery_hints = Vec::new();
        let mut change_counter = None;

        if change_grains > 0 {
            let cc = self.data.counters.allocate_next(fed_id, out_tree_id)?;
            let change_secret = derive_note_secret(&self.master_seed, fed_id, out_tree_id, cc);
            let change_note_id = compute_note_id(&change_secret);
            let change_cm = compute_commitment(
                fed_id,
                out_tree_id,
                change_grains,
                &BEARER_LOCK_HASH,
                &change_note_id,
            )?;
            let change_hint =
                encrypt_recovery_hint(&change_secret, change_grains, &BEARER_LOCK_HASH)?;
            out_commitments.push(change_cm);
            recovery_hints.push(change_hint);
            change_counter = Some(cc);
        }

        // Recipient bearer/locked output note with fresh OS random 32-byte secret.
        let mut recip_secret = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(recip_secret.as_mut());
        let recip_note_id = compute_note_id(&recip_secret);
        let recip_lock_hash = lock_descriptor
            .as_ref()
            .map(LockDescriptor::lock_hash)
            .unwrap_or(BEARER_LOCK_HASH);
        let recip_cm = compute_commitment(
            fed_id,
            out_tree_id,
            amount_grains,
            &recip_lock_hash,
            &recip_note_id,
        )?;
        out_commitments.push(recip_cm);

        let request_id = random_request_id("swap_send");
        let bind_digest = compute_swap_bind_digest(&request_id, &recovery_hints);
        let gateway_url = self
            .data
            .federations
            .get(&hex::encode(fed_id))
            .and_then(|r| r.guardian_urls.first())
            .cloned()
            .unwrap_or_default();

        // C1: WAL persist-before-broadcast — durably persist `PendingSendRecord` & mark inputs
        // `PendingSend` BEFORE proving or calling `client.swap(...)`!
        let pending_rec = PendingSendRecord {
            request_id: request_id.clone(),
            fed_id: *fed_id,
            suite_id: info.suite_id,
            gateway_url,
            in_tree_id,
            out_tree_id,
            input_note_ids: input_note_ids.clone(),
            input_nullifiers,
            change_counter,
            change_amount: change_grains,
            recipient_secret: *recip_secret,
            recipient_amount: amount_grains,
            recipient_lock_desc: lock_descriptor.map(|d| d.to_bytes()),
            out_commitments,
            bind_digest,
            recovery_hints,
            fee_grains: swap_fee,
            memo: memo.to_string(),
        };
        let selected_set: BTreeSet<&str> = input_note_ids.iter().map(String::as_str).collect();
        for n in &mut self.data.notes {
            if selected_set.contains(n.id.as_str()) {
                n.state = WalletNoteState::PendingSend {
                    request_id: request_id.clone(),
                };
            }
        }
        self.data
            .pending_sends
            .insert(request_id.clone(), pending_rec);
        self.save()?;

        self.resume_pending_send(&request_id).await
    }

    /// Execute or idempotently resume a write-ahead `PendingSendRecord` by `request_id`, reusing
    /// the exact persisted `request_id`, `recipient_secret`, `change_counter`, `out_commitments`,
    /// `bind_digest`, and `recovery_hints` so a lost HTTP response never strands funds or tokens.
    pub async fn resume_pending_send(&mut self, request_id: &str) -> WalletResult<SendResult> {
        let rec = self
            .data
            .pending_sends
            .get(request_id)
            .cloned()
            .ok_or_else(|| {
                WalletError::InvalidArgument(format!("unknown pending send {request_id}"))
            })?;
        let fed_id = rec.fed_id;
        let info = self.sync_federation(&fed_id).await?;

        let mut selected = Vec::with_capacity(rec.input_note_ids.len());
        for id in &rec.input_note_ids {
            let note = self
                .data
                .notes
                .iter()
                .find(|n| n.id == *id)
                .cloned()
                .ok_or_else(|| {
                    WalletError::Storage(format!(
                        "missing input note {id} for pending send {request_id}"
                    ))
                })?;
            selected.push(note);
        }

        let (input_witnesses, nullifiers, in_lock_hashes, anchor_root) = self
            .prepare_input_witnesses(&fed_id, rec.in_tree_id, &selected)
            .await?;

        let mut out_witnesses = Vec::with_capacity(rec.out_commitments.len());
        let mut change_secret_opt = None;
        if let Some(cc) = rec.change_counter {
            let change_secret = derive_note_secret(&self.master_seed, &fed_id, rec.out_tree_id, cc);
            let change_note_id = compute_note_id(&change_secret);
            out_witnesses.push(OutputNoteWitness {
                out_note_id: change_note_id,
                out_amount: rec.change_amount,
                out_lock_hash: BEARER_LOCK_HASH,
            });
            change_secret_opt = Some(*change_secret);
        }

        let recip_lock_hash = match &rec.recipient_lock_desc {
            Some(bytes) => LockDescriptor::from_bytes(bytes)?.lock_hash(),
            None => BEARER_LOCK_HASH,
        };
        let recip_note_id = compute_note_id(&rec.recipient_secret);
        let recip_output_pos = out_witnesses.len();
        out_witnesses.push(OutputNoteWitness {
            out_note_id: recip_note_id,
            out_amount: rec.recipient_amount,
            out_lock_hash: recip_lock_hash,
        });

        let expected_outputs = rec.out_commitments.len();
        let pub_inputs = SwapMeltPublicInputs {
            federation_id: fed_id,
            in_tree_id: rec.in_tree_id,
            out_tree_id: rec.out_tree_id,
            anchor_root,
            nullifiers: nullifiers.clone(),
            out_commitments: rec.out_commitments.clone(),
            in_lock_hashes: in_lock_hashes.clone(),
            melt_amount: 0,
            fee: rec.fee_grains,
            bind_digest: rec.bind_digest,
        };
        let witness = SwapMeltWitness {
            inputs: input_witnesses,
            outputs: out_witnesses,
        };

        let proof = prove_blocking(pub_inputs, witness).await?;
        let swap_req = SwapRequest {
            request_id: rec.request_id.clone(),
            in_tree_id: rec.in_tree_id,
            out_tree_id: rec.out_tree_id,
            anchor_root,
            nullifiers,
            out_commitments: rec.out_commitments.clone(),
            in_lock_hashes,
            fee: rec.fee_grains,
            bind_digest: rec.bind_digest,
            stark_proof_b64: BASE64_STD.encode(proof.as_bytes()),
            lock_witnesses: Vec::new(),
            recovery_hints: rec.recovery_hints.clone(),
        };

        let client = self.client_for(&fed_id)?;
        let (swap_resp, swap_guardian) = client.swap_with_guardian(&swap_req).await?;
        verify_swap_response(
            &info,
            &swap_resp,
            expected_outputs,
            &rec.request_id,
            rec.out_tree_id,
        )?;

        let recip_leaf = *swap_resp
            .leaf_indices
            .get(recip_output_pos)
            .ok_or_else(|| {
                WalletError::InvalidResponse(format!(
                    "swap response missing recipient leaf_index at position {recip_output_pos}"
                ))
            })?;

        // H8: Unconditionally verify recipient leaf inclusion via 1,024-leaf subtree (even when
        // `change_grains == 0`!) BEFORE marking input notes Spent or deleting `PendingSendRecord`!
        let recip_cm = compute_commitment(
            &fed_id,
            rec.out_tree_id,
            rec.recipient_amount,
            &recip_lock_hash,
            &recip_note_id,
        )?;
        let _ = self
            .fetch_verified_path_via_subtree_preferring(
                &fed_id,
                rec.out_tree_id,
                recip_leaf,
                &recip_cm,
                Some(swap_guardian),
            )
            .await?;

        // Verify optional change leaf inclusion BEFORE mutating any input note state or WAL!
        let verified_change_note = if let (Some(cc), Some(change_secret)) =
            (rec.change_counter, change_secret_opt)
        {
            let change_leaf = *swap_resp.leaf_indices.first().ok_or_else(|| {
                WalletError::InvalidResponse("swap response missing change leaf_index".into())
            })?;
            let already_present = self.data.notes.iter().any(|n| {
                n.fed_id == fed_id && n.tree_id == rec.out_tree_id && n.leaf_index == change_leaf
            });
            if !already_present {
                let change_cm = compute_commitment(
                    &fed_id,
                    rec.out_tree_id,
                    rec.change_amount,
                    &BEARER_LOCK_HASH,
                    &compute_note_id(&change_secret),
                )?;
                let (change_path, change_root) = self
                    .fetch_verified_path_via_subtree(
                        &fed_id,
                        rec.out_tree_id,
                        change_leaf,
                        &change_cm,
                    )
                    .await?;
                Some((cc, change_secret, change_leaf, change_path, change_root))
            } else {
                None
            }
        } else {
            None
        };

        // All subtree verifications succeeded — now atomically mark inputs Spent, record change,
        // and remove `PendingSendRecord`.
        let spent_ids: BTreeSet<&str> = rec.input_note_ids.iter().map(String::as_str).collect();
        for n in &mut self.data.notes {
            if spent_ids.contains(n.id.as_str()) {
                n.state = WalletNoteState::Spent;
            }
        }
        if let Some((cc, change_secret, change_leaf, change_path, change_root)) =
            verified_change_note
        {
            let note_id = self.data.allocate_local_id("note");
            self.data.notes.push(WalletNote {
                id: note_id,
                fed_id,
                tree_id: rec.out_tree_id,
                leaf_index: change_leaf,
                amount: rec.change_amount,
                lock_hash: BEARER_LOCK_HASH,
                lock_desc: None,
                secret: change_secret,
                hd_counter: Some(cc),
                state: WalletNoteState::Unspent,
                cached_path: Some(change_path),
                cached_anchor_root: Some(change_root),
            });
        }

        self.data.pending_sends.remove(request_id);
        self.save()?;

        let token_v1 = TokenV1 {
            version: TOKEN_VERSION_V1,
            suite_id: rec.suite_id,
            fed_id,
            gateway_url: rec.gateway_url,
            memo: rec.memo,
            notes: vec![CompactNote {
                tree_id: rec.out_tree_id,
                leaf_index: recip_leaf,
                amount: rec.recipient_amount,
                secret: rec.recipient_secret,
                lock_desc: rec.recipient_lock_desc,
            }],
        };
        let token = token_v1.encode_string()?;

        Ok(SendResult {
            token,
            amount_grains: rec.recipient_amount,
            fee_grains: rec.fee_grains,
            change_grains: rec.change_amount,
            swap: swap_resp,
        })
    }

    // -----------------------------------------------------------------------
    // Receiving (MANDATORY Swap-on-Receipt per SIP-0002 §3.6 & §4!)
    // -----------------------------------------------------------------------

    /// Receive a portable `scashA...` bearer (or P2PK-locked) token via **mandatory swap-on-receipt**.
    /// Rejects unknown federations (never silently auto-joins) and rejects HTLC-locked notes
    /// (requiring explicit `htlc_claim()` or `htlc_refund()`).
    pub async fn receive(&mut self, token_str: &str) -> WalletResult<(WalletNote, SwapResponse)> {
        self.receive_with_htlc_options(token_str, ReceiveMode::Plain)
            .await
    }

    /// Receive an HTLC-locked `scashA...` token by supplying the 32-byte `preimage` and signing
    /// with this wallet's SQIsign Level 1 keypair. Enforces all C8 preimage-reveal safety gates
    /// before revealing `preimage` to any guardian.
    pub async fn htlc_claim(
        &mut self,
        token_str: &str,
        preimage: Hash32,
    ) -> WalletResult<(WalletNote, SwapResponse)> {
        self.receive_with_htlc_options(token_str, ReceiveMode::HtlcClaim(preimage))
            .await
    }

    /// Reclaim an expired HTLC (or P2PK) `scashA...` token via the refund path once
    /// attested `epoch_timestamp >= locktime`.
    pub async fn htlc_refund(
        &mut self,
        token_str: &str,
    ) -> WalletResult<(WalletNote, SwapResponse)> {
        self.receive_with_htlc_options(token_str, ReceiveMode::Refund)
            .await
    }

    async fn receive_with_htlc_options(
        &mut self,
        token_str: &str,
        mode: ReceiveMode,
    ) -> WalletResult<(WalletNote, SwapResponse)> {
        let token = TokenV1::decode_string(token_str)?;
        if token.suite_id != SUITE_PQ_STARK_BLAKE3 {
            return Err(WalletError::InvalidArgument(format!(
                "unsupported token suite_id 0x{:02x}",
                token.suite_id
            )));
        }
        if token.notes.is_empty() || token.notes.len() > MAX_SWAP_INPUTS {
            return Err(WalletError::InvalidArgument(format!(
                "token note count {} outside supported 1..={MAX_SWAP_INPUTS}",
                token.notes.len()
            )));
        }

        // C8: NEVER silently auto-join an unknown federation from untrusted `token.gateway_url`!
        let fed_id = token.fed_id;
        let fed_key = hex::encode(fed_id);
        if !self.data.federations.contains_key(&fed_key) {
            return Err(WalletError::UnknownFederation(fed_key));
        }

        // Pre-validate lock descriptors before network/proving/counter allocation (C8):
        // - Plain `receive()` MUST reject HTLC-locked notes.
        // - `htlc_claim()` MUST require `token.notes.len() == 1`, valid HTLC lock, matching
        //   preimage/digest, matching `receiver_pk`, sufficient amount + matching `fed_id` against
        //   any stored `HtlcSecretRecord`, non-expired attested locktime, and quorum UNSPENT!
        let mut pre_parsed_locks: Vec<(usize, LockDescriptor)> = Vec::new();
        for (idx, cn) in token.notes.iter().enumerate() {
            if let Some(raw) = &cn.lock_desc {
                let desc = LockDescriptor::from_bytes(raw)?;
                if matches!(mode, ReceiveMode::Plain) && matches!(desc, LockDescriptor::Htlc(_)) {
                    return Err(WalletError::Htlc(
                        "HTLC-locked notes cannot be claimed via plain receive(); use htlc_claim() or htlc_refund()"
                            .into(),
                    ));
                }
                pre_parsed_locks.push((idx, desc));
            }
        }

        let (my_pk, my_sk) = self.sqisign_keypair();
        if let ReceiveMode::HtlcClaim(preimage) = mode {
            // C8 Gate 1: Prevent bundling an underpaid HTLC with decoy notes to leak preimage!
            if token.notes.len() != 1 {
                return Err(WalletError::Htlc(format!(
                    "HTLC claim requires exactly 1 note in token, got {}",
                    token.notes.len()
                )));
            }
            let htlc = match pre_parsed_locks.first() {
                Some((0, LockDescriptor::Htlc(h))) => h,
                _ => {
                    return Err(WalletError::Htlc(
                        "htlc_claim requires an HTLC-locked note".into(),
                    ));
                }
            };
            if compute_htlc_digest(&preimage) != htlc.htlc_digest {
                return Err(WalletError::Htlc(
                    "supplied preimage does not match HTLC digest".into(),
                ));
            }
            // C8 Gate 2: Match stored `HtlcSecretRecord` amount & federation binding if present!
            if let Some(secret_rec) = self.data.htlc_secrets.get(&hex::encode(htlc.htlc_digest)) {
                if token.notes[0].amount < secret_rec.amount_grains {
                    return Err(WalletError::Htlc(format!(
                        "refusing to reveal HTLC preimage: note amount {} < expected invoice amount {}",
                        token.notes[0].amount, secret_rec.amount_grains
                    )));
                }
                if let Some(ref expected_fed) = secret_rec.fed_id {
                    if *expected_fed != fed_key {
                        return Err(WalletError::Htlc(format!(
                            "refusing to reveal HTLC preimage: token federation {fed_key} does not match invoice federation {expected_fed}"
                        )));
                    }
                }
            }
            // C8 Gate 3: Verify receiver_pk matches this wallet's SQIsign pubkey!
            if htlc.receiver_pk != my_pk {
                return Err(WalletError::Htlc(
                    "refusing to reveal HTLC preimage: HTLC receiver_pk does not match this wallet's SQIsign pubkey"
                        .into(),
                ));
            }
        }

        let in_tree_id = token.notes[0].tree_id;
        if token.notes.iter().any(|n| n.tree_id != in_tree_id) {
            return Err(WalletError::InvalidArgument(
                "all notes in a single swap-on-receipt token must share one tree_id".into(),
            ));
        }

        // Fast-path idempotent replay check: if this wallet already completed receiving this exact
        // token (same federation, tree, and input nullifier set), return the existing note & cached
        // SwapResponse without allocating an HD counter, proving a STARK, or hitting a 409 conflict.
        let mut pre_nullifiers = Vec::with_capacity(token.notes.len());
        for cn in &token.notes {
            let lock_hash = match &cn.lock_desc {
                Some(raw) => LockDescriptor::from_bytes(raw)?.lock_hash(),
                None => BEARER_LOCK_HASH,
            };
            let note_id = compute_note_id(&cn.secret);
            let cm = compute_commitment(&fed_id, in_tree_id, cn.amount, &lock_hash, &note_id)?;
            pre_nullifiers.push(compute_nullifier(&fed_id, in_tree_id, &cm, &cn.secret));
        }
        let pre_pending_rx_key = format!(
            "{}:{}:{}",
            hex::encode(fed_id),
            in_tree_id,
            hex::encode(pre_nullifiers[0])
        );
        let completed_rx_key = compute_completed_receive_key(&fed_id, in_tree_id, &pre_nullifiers);
        if matches!(mode, ReceiveMode::Plain)
            && !self.data.pending_receives.contains_key(&pre_pending_rx_key)
        {
            if let Some(done) = self.data.completed_receives.get(&completed_rx_key) {
                if let Some(existing_note) = self.data.notes.iter().find(|n| n.id == done.note_id) {
                    return Ok((existing_note.clone(), done.swap_response.clone()));
                }
            }
        }

        let info = self.sync_federation(&fed_id).await?;
        let attested_epoch_ts = self.attested_epoch_timestamp(&fed_id)?;

        if let ReceiveMode::HtlcClaim(_) = mode {
            let Some((_, LockDescriptor::Htlc(htlc))) = pre_parsed_locks.first() else {
                unreachable!("validated above");
            };
            // C8 Gate 4 + C9: Require `htlc.locktime == 0 || attested_epoch_ts < htlc.locktime`!
            if htlc.locktime != 0 && attested_epoch_ts >= htlc.locktime {
                return Err(WalletError::Htlc(format!(
                    "refusing to reveal HTLC preimage: locktime {} already expired at attested epoch_timestamp {attested_epoch_ts}",
                    htlc.locktime
                )));
            }
            // C8 Gate 5 + H9: Require quorum-verified `/v1/checkstate == UNSPENT` BEFORE revealing preimage!
            let cn = &token.notes[0];
            let lock_hash = LockDescriptor::Htlc(htlc.clone()).lock_hash();
            let cm = compute_commitment(
                &fed_id,
                in_tree_id,
                cn.amount,
                &lock_hash,
                &compute_note_id(&cn.secret),
            )?;
            let nf = compute_nullifier(&fed_id, in_tree_id, &cm, &cn.secret);
            let states = self.checkstate_private(&fed_id, in_tree_id, &[nf]).await?;
            if states.first().copied() != Some(NullifierState::Unspent) {
                return Err(WalletError::Htlc(
                    "refusing to reveal HTLC preimage: note is not UNSPENT across guardian quorum"
                        .into(),
                ));
            }
        } else if matches!(mode, ReceiveMode::Refund) {
            for (_, desc) in &pre_parsed_locks {
                if let LockDescriptor::Htlc(htlc) = desc {
                    if htlc.refund_pk != my_pk {
                        return Err(WalletError::Htlc(
                            "HTLC refund_pk does not match this wallet's SQIsign pubkey".into(),
                        ));
                    }
                    if htlc.locktime == 0 || attested_epoch_ts < htlc.locktime {
                        return Err(WalletError::Htlc(format!(
                            "HTLC locktime {} not yet reached at attested epoch_timestamp {attested_epoch_ts}",
                            htlc.locktime
                        )));
                    }
                }
            }
        }

        let total_in: u64 = token
            .notes
            .iter()
            .try_fold(0u64, |acc, n| acc.checked_add(n.amount))
            .ok_or_else(|| WalletError::InvalidArgument("token amount overflow".into()))?;
        let swap_fee = info.fees.swap_fee_grains;
        if swap_fee > MAX_REASONABLE_SWAP_FEE_GRAINS {
            return Err(WalletError::InvalidResponse(format!(
                "swap_fee_grains {swap_fee} exceeds client safety ceiling {MAX_REASONABLE_SWAP_FEE_GRAINS}"
            )));
        }
        if total_in <= swap_fee {
            return Err(WalletError::InvalidArgument(format!(
                "token amount {total_in} grains is not enough to cover swap fee ({swap_fee} grains)"
            )));
        }
        let out_amount = total_in - swap_fee;
        self.enforce_soft_cap(&fed_id, out_amount)?;

        // M6: Fetch 1,024-leaf privacy subtree bucket(s) against a single attested `anchor_root`
        // with bounded retries (up to 4 attempts) on concurrent-append root shifts!
        let client = self.client_for(&fed_id)?;
        let (input_witnesses, nullifiers, in_lock_hashes, parsed_locks, anchor_root) = {
            let mut last_err = None;
            let mut resolved = None;
            for _attempt in 0..SUBTREE_SYNC_MAX_ATTEMPTS {
                let root_resp = client.merkle_root(in_tree_id).await?;
                verify_merkle_root_response(&info, &root_resp)?;
                let anchor_root = root_resp.anchor_root;

                let mut bucket_cache: BTreeMap<u32, MerkleSubtreeResponse> = BTreeMap::new();
                let mut input_witnesses = Vec::with_capacity(token.notes.len());
                let mut nullifiers = Vec::with_capacity(token.notes.len());
                let mut in_lock_hashes = Vec::with_capacity(token.notes.len());
                let mut parsed_locks: Vec<(usize, LockDescriptor)> = Vec::new();
                let mut mismatch = false;

                for (idx, cn) in token.notes.iter().enumerate() {
                    let lock_hash = match &cn.lock_desc {
                        Some(raw) => {
                            let desc = LockDescriptor::from_bytes(raw)?;
                            let lh = desc.lock_hash();
                            parsed_locks.push((idx, desc));
                            lh
                        }
                        None => BEARER_LOCK_HASH,
                    };
                    let note_id = compute_note_id(&cn.secret);
                    let cm =
                        compute_commitment(&fed_id, in_tree_id, cn.amount, &lock_hash, &note_id)?;
                    let nf = compute_nullifier(&fed_id, in_tree_id, &cm, &cn.secret);

                    let bucket_index = cn.leaf_index / SUBTREE_BUCKET_SIZE;
                    if let std::collections::btree_map::Entry::Vacant(e) =
                        bucket_cache.entry(bucket_index)
                    {
                        let sub = client.merkle_subtree(in_tree_id, bucket_index).await?;
                        if sub.anchor_root == anchor_root {
                            if let Some(rec) = self.data.federations.get_mut(&fed_key) {
                                rec.cached_subtrees.insert(
                                    FederationRecord::subtree_key(in_tree_id, bucket_index),
                                    sub.clone(),
                                );
                            }
                        }
                        e.insert(sub);
                    }
                    let subtree = &bucket_cache[&bucket_index];
                    match verify_and_extract_subtree_path(
                        &info,
                        subtree,
                        Some(&root_resp),
                        cn.leaf_index,
                        &cm,
                    ) {
                        Ok(path) => {
                            input_witnesses.push(InputNoteWitness {
                                secret: cn.secret,
                                amount: cn.amount,
                                leaf_index: cn.leaf_index,
                                merkle_path: path.as_array()?,
                            });
                            nullifiers.push(nf);
                            in_lock_hashes.push(lock_hash);
                        }
                        Err(err @ WalletError::InvalidSubtree(_)) => {
                            last_err = Some(err);
                            mismatch = true;
                            break;
                        }
                        Err(err) => return Err(err),
                    }
                }

                if !mismatch {
                    resolved = Some((
                        input_witnesses,
                        nullifiers,
                        in_lock_hashes,
                        parsed_locks,
                        anchor_root,
                    ));
                    break;
                }
            }
            match resolved {
                Some(v) => v,
                None => {
                    return Err(last_err.unwrap_or_else(|| {
                        WalletError::InvalidSubtree(
                            "failed to fetch consistent subtree for received token".into(),
                        )
                    }));
                }
            }
        };

        // Reuse persisted `(out_tree_id, hd_counter, request_id, fee_grains, out_amount, ...)` if
        // retrying a previously interrupted swap-on-receipt, guaranteeing bit-for-bit idempotency
        // even if federation fees change between attempts (#5)!
        let pending_rx_key = format!(
            "{}:{}:{}",
            hex::encode(fed_id),
            in_tree_id,
            hex::encode(nullifiers[0])
        );
        let persisted_mode = match mode {
            ReceiveMode::Plain => PendingReceiveMode::Plain,
            ReceiveMode::HtlcClaim(preimage) => PendingReceiveMode::HtlcClaim { preimage },
            ReceiveMode::Refund => PendingReceiveMode::Refund,
        };
        let (
            mut out_tree_id,
            mut rx_counter,
            mut request_id,
            mut effective_swap_fee,
            mut effective_out_amount,
        ) = if let Some(prev) = self.data.pending_receives.get(&pending_rx_key).cloned() {
            let (fee_u, out_u) = if prev.out_amount > 0 {
                (prev.fee_grains, prev.out_amount)
            } else {
                (swap_fee, out_amount)
            };
            (
                prev.out_tree_id,
                prev.hd_counter,
                prev.request_id,
                fee_u,
                out_u,
            )
        } else {
            let out_tid = info.trees.active_tree_id;
            let counter = self.data.counters.allocate_next(&fed_id, out_tid)?;
            let req_id = derive_receive_request_id(
                &self.master_seed,
                &fed_id,
                out_tid,
                counter,
                &nullifiers[0],
            );
            let rx_secret_init = derive_note_secret(&self.master_seed, &fed_id, out_tid, counter);
            let rx_note_id_init = compute_note_id(&rx_secret_init);
            let rx_cm_init = compute_commitment(
                &fed_id,
                out_tid,
                out_amount,
                &BEARER_LOCK_HASH,
                &rx_note_id_init,
            )?;
            let rx_hint_init =
                encrypt_recovery_hint(&rx_secret_init, out_amount, &BEARER_LOCK_HASH)?;
            let hints_init = vec![rx_hint_init];
            let bind_init = compute_swap_bind_digest(&req_id, &hints_init);
            self.data.pending_receives.insert(
                pending_rx_key.clone(),
                PendingReceiveRecord {
                    out_tree_id: out_tid,
                    hd_counter: counter,
                    request_id: req_id.clone(),
                    token_str: token_str.to_string(),
                    fee_grains: swap_fee,
                    out_amount,
                    out_commitments: vec![rx_cm_init],
                    bind_digest: Some(bind_init),
                    recovery_hints: hints_init,
                    mode: persisted_mode.clone(),
                },
            );
            self.save()?;
            (out_tid, counter, req_id, swap_fee, out_amount)
        };

        let refund_path = matches!(mode, ReceiveMode::Refund);
        let htlc_preimage = match mode {
            ReceiveMode::HtlcClaim(pre) => Some(pre),
            _ => None,
        };

        let attempt_swap = async |out_tid: u32,
                                  counter: u32,
                                  req_id: &str,
                                  fee_used: u64,
                                  out_amt: u64,
                                  my_sk: &[u8]|
               -> WalletResult<(SwapResponse, usize, Hash32, Hash32)> {
            let rx_secret = derive_note_secret(&self.master_seed, &fed_id, out_tid, counter);
            let rx_note_id = compute_note_id(&rx_secret);
            let rx_cm =
                compute_commitment(&fed_id, out_tid, out_amt, &BEARER_LOCK_HASH, &rx_note_id)?;
            let rx_hint = encrypt_recovery_hint(&rx_secret, out_amt, &BEARER_LOCK_HASH)?;
            let recovery_hints = vec![rx_hint];
            let bind_digest = compute_swap_bind_digest(req_id, &recovery_hints);
            let out_commitments = vec![rx_cm];

            let mut lock_witnesses = Vec::new();
            if !parsed_locks.is_empty() {
                let spend_digest = compute_spend_digest(
                    &fed_id,
                    in_tree_id,
                    out_tid,
                    &nullifiers,
                    &out_commitments,
                    0,
                    fee_used,
                    &bind_digest,
                )?;
                for (input_index, desc) in &parsed_locks {
                    let sig = sign_message(my_sk, &spend_digest)?;
                    let witness = match desc {
                        LockDescriptor::P2pk(_) => {
                            if refund_path {
                                LockWitness::P2pk(P2pkWitness::Refund { sig })
                            } else {
                                LockWitness::P2pk(P2pkWitness::Receiver { sig })
                            }
                        }
                        LockDescriptor::Htlc(htlc) => {
                            if refund_path {
                                LockWitness::Htlc(HtlcWitness::Refund { sig })
                            } else {
                                let preimage = htlc_preimage.ok_or_else(|| {
                                    WalletError::Htlc(
                                        "HTLC claim requires explicit 32-byte preimage via htlc_claim()"
                                            .into(),
                                    )
                                })?;
                                if compute_htlc_digest(&preimage) != htlc.htlc_digest {
                                    return Err(WalletError::Htlc(
                                        "supplied preimage does not match HTLC digest".into(),
                                    ));
                                }
                                LockWitness::Htlc(HtlcWitness::Claim { preimage, sig })
                            }
                        }
                    };
                    lock_witnesses.push(LockAuthorization {
                        input_index: *input_index,
                        descriptor: desc.clone(),
                        witness,
                    });
                }
            }

            let pub_inputs = SwapMeltPublicInputs {
                federation_id: fed_id,
                in_tree_id,
                out_tree_id: out_tid,
                anchor_root,
                nullifiers: nullifiers.clone(),
                out_commitments: out_commitments.clone(),
                in_lock_hashes: in_lock_hashes.clone(),
                melt_amount: 0,
                fee: fee_used,
                bind_digest,
            };
            let witness = SwapMeltWitness {
                inputs: input_witnesses.clone(),
                outputs: vec![OutputNoteWitness {
                    out_note_id: rx_note_id,
                    out_amount: out_amt,
                    out_lock_hash: BEARER_LOCK_HASH,
                }],
            };

            let proof = prove_blocking(pub_inputs, witness).await?;
            let swap_req = SwapRequest {
                request_id: req_id.to_string(),
                in_tree_id,
                out_tree_id: out_tid,
                anchor_root,
                nullifiers: nullifiers.clone(),
                out_commitments,
                in_lock_hashes: in_lock_hashes.clone(),
                fee: fee_used,
                bind_digest,
                stark_proof_b64: BASE64_STD.encode(proof.as_bytes()),
                lock_witnesses,
                recovery_hints,
            };
            let (swap_resp, swap_guardian) = client.swap_with_guardian(&swap_req).await?;
            Ok((swap_resp, swap_guardian, *rx_secret, rx_cm))
        };

        let (swap_resp, swap_guardian, rx_secret, rx_cm) = match attempt_swap(
            out_tree_id,
            rx_counter,
            &request_id,
            effective_swap_fee,
            effective_out_amount,
            &my_sk,
        )
        .await
        {
            Ok(v) => v,
            Err(err)
                if out_tree_id != info.trees.active_tree_id && is_tree_rotation_rejection(&err) =>
            {
                // H6: Original receive did not commit before tree rotation — re-allocate on
                // new `active_tree_id`, persist updated PendingReceiveRecord, and retry cleanly!
                out_tree_id = info.trees.active_tree_id;
                rx_counter = self.data.counters.allocate_next(&fed_id, out_tree_id)?;
                effective_swap_fee = swap_fee;
                effective_out_amount = out_amount;
                request_id = derive_receive_request_id(
                    &self.master_seed,
                    &fed_id,
                    out_tree_id,
                    rx_counter,
                    &nullifiers[0],
                );
                let rx_secret_rot =
                    derive_note_secret(&self.master_seed, &fed_id, out_tree_id, rx_counter);
                let rx_cm_rot = compute_commitment(
                    &fed_id,
                    out_tree_id,
                    effective_out_amount,
                    &BEARER_LOCK_HASH,
                    &compute_note_id(&rx_secret_rot),
                )?;
                let rx_hint_rot =
                    encrypt_recovery_hint(&rx_secret_rot, effective_out_amount, &BEARER_LOCK_HASH)?;
                let hints_rot = vec![rx_hint_rot];
                let bind_rot = compute_swap_bind_digest(&request_id, &hints_rot);
                self.data.pending_receives.insert(
                    pending_rx_key.clone(),
                    PendingReceiveRecord {
                        out_tree_id,
                        hd_counter: rx_counter,
                        request_id: request_id.clone(),
                        token_str: token_str.to_string(),
                        fee_grains: effective_swap_fee,
                        out_amount: effective_out_amount,
                        out_commitments: vec![rx_cm_rot],
                        bind_digest: Some(bind_rot),
                        recovery_hints: hints_rot,
                        mode: persisted_mode.clone(),
                    },
                );
                self.save()?;
                attempt_swap(
                    out_tree_id,
                    rx_counter,
                    &request_id,
                    effective_swap_fee,
                    effective_out_amount,
                    &my_sk,
                )
                .await?
            }
            Err(err) => return Err(err),
        };

        verify_swap_response(&info, &swap_resp, 1, &request_id, out_tree_id)?;
        let new_leaf_index = *swap_resp.leaf_indices.first().ok_or_else(|| {
            WalletError::InvalidResponse("swap response missing leaf_index".into())
        })?;
        let (rx_path, rx_root) = self
            .fetch_verified_path_via_subtree_preferring(
                &fed_id,
                out_tree_id,
                new_leaf_index,
                &rx_cm,
                Some(swap_guardian),
            )
            .await?;

        self.data.pending_receives.remove(&pending_rx_key);
        let cache_plain_receive = matches!(mode, ReceiveMode::Plain);
        if let Some(existing) = self.data.notes.iter().find(|n| {
            n.fed_id == fed_id && n.tree_id == out_tree_id && n.leaf_index == new_leaf_index
        }) {
            let note = existing.clone();
            if cache_plain_receive {
                self.record_completed_plain_receive(
                    completed_rx_key,
                    note.id.clone(),
                    swap_resp.clone(),
                );
            }
            self.save()?;
            return Ok((note, swap_resp));
        }

        let new_note = WalletNote {
            id: self.data.allocate_local_id("note"),
            fed_id,
            tree_id: out_tree_id,
            leaf_index: new_leaf_index,
            amount: effective_out_amount,
            lock_hash: BEARER_LOCK_HASH,
            lock_desc: None,
            secret: rx_secret,
            hd_counter: Some(rx_counter),
            state: WalletNoteState::Unspent,
            cached_path: Some(rx_path),
            cached_anchor_root: Some(rx_root),
        };
        self.data.notes.push(new_note.clone());
        if cache_plain_receive {
            self.record_completed_plain_receive(
                completed_rx_key,
                new_note.id.clone(),
                swap_resp.clone(),
            );
        }
        self.save()?;

        Ok((new_note, swap_resp))
    }

    fn record_completed_plain_receive(
        &mut self,
        completed_rx_key: String,
        note_id: String,
        swap_response: SwapResponse,
    ) {
        const MAX_COMPLETED_RECEIVES: usize = 64;
        let recorded_seq = self.data.next_local_seq;
        self.data.next_local_seq = self.data.next_local_seq.saturating_add(1);
        self.data.completed_receives.insert(
            completed_rx_key,
            CompletedReceiveRecord {
                note_id,
                swap_response,
                recorded_seq,
            },
        );
        while self.data.completed_receives.len() > MAX_COMPLETED_RECEIVES {
            let oldest = self
                .data
                .completed_receives
                .iter()
                .min_by_key(|(_, v)| v.recorded_seq)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                self.data.completed_receives.remove(&k);
            } else {
                break;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Melting (Write-Ahead Crash-Safe eCash -> Scruple L1 `xsl1:`/`xsl2:`)
    // -----------------------------------------------------------------------

    /// Melt eCash on `fed_id` directly to a Bech32m Scruple L1 address (`xsl1:` or `xsl2:`),
    /// persisting a write-ahead `PendingMeltRecord` BEFORE proving/broadcasting, attaching
    /// `refund_recovery_hint` on Path B (`use_refund_note = true`) committed in `bind_digest`,
    /// and tracking `PENDING`/`AWAITING_REFILL`/`BROADCAST`/`CONFIRMED`/`REFUNDED`.
    pub async fn melt(
        &mut self,
        fed_id: &Hash32,
        target_address: &str,
        amount_grains: u64,
        speed: MeltSpeed,
        use_refund_note: bool,
    ) -> WalletResult<MeltSubmission> {
        let (addr_ver, addr_hash) = parse_bech32m_for_network(target_address, self.data.network)?;
        if amount_grains < DUST_FLOOR {
            return Err(WalletError::InvalidArgument(format!(
                "melt amount {amount_grains} below DUST_FLOOR ({DUST_FLOOR})"
            )));
        }

        // M13: reconcile stale local spent/pending note states before coin selection!
        self.sync_note_states(fed_id).await?;

        let info = self.sync_federation(fed_id).await?;
        let client = self.client_for(fed_id)?;
        let quote = client
            .create_melt_quote(&MeltQuoteRequest {
                address: target_address.to_string(),
                amount_grains,
                speed,
            })
            .await?;

        // H6: Strictly validate returned MeltQuote fields against caller request & quorum fee policy!
        if quote.amount_grains != amount_grains {
            return Err(WalletError::InvalidResponse(format!(
                "melt quote amount_grains {} does not match requested {amount_grains}",
                quote.amount_grains
            )));
        }
        if quote.address != target_address {
            return Err(WalletError::InvalidResponse(format!(
                "melt quote address {:?} does not match requested {:?}",
                quote.address, target_address
            )));
        }
        if quote.speed != speed {
            return Err(WalletError::InvalidResponse(format!(
                "melt quote speed {:?} does not match requested {speed:?}",
                quote.speed
            )));
        }
        let base_reserve = match speed {
            MeltSpeed::Batched => info.fees.min_melt_fee_reserve_grains,
            MeltSpeed::Immediate => info.fees.min_melt_fee_reserve_grains.saturating_mul(2),
        };
        let max_reasonable_fee_reserve = base_reserve.max(DUST_FLOOR).saturating_mul(4);
        if quote.fee_reserve_grains > max_reasonable_fee_reserve {
            return Err(WalletError::InvalidResponse(format!(
                "melt quote fee_reserve_grains {} exceeds safe ceiling {max_reasonable_fee_reserve} (quorum min_melt_fee_reserve_grains={})",
                quote.fee_reserve_grains, info.fees.min_melt_fee_reserve_grains
            )));
        }

        // Cross-check MeltQuote across >= M distinct guardians when N > 1 (H6 / H7 defense-in-depth).
        if client.urls().len() > 1 {
            let threshold = info.custody.threshold as usize;
            let mut matched_quorum = false;
            for attempt in 0..2usize {
                let mut set = tokio::task::JoinSet::new();
                for idx in 0..client.urls().len() {
                    let c = client.clone();
                    let qid = quote.quote_id.clone();
                    set.spawn(async move { c.get_melt_quote_at(&qid, idx).await });
                }
                let mut agree_count = 0usize;
                while let Some(joined) = set.join_next().await {
                    if let Ok(Ok(q_i)) = joined {
                        if q_i.quote_id == quote.quote_id
                            && q_i.address == quote.address
                            && q_i.amount_grains == quote.amount_grains
                            && q_i.fee_reserve_grains == quote.fee_reserve_grains
                            && q_i.speed == quote.speed
                        {
                            agree_count += 1;
                            if agree_count >= threshold {
                                matched_quorum = true;
                                break;
                            }
                        }
                    }
                }
                if matched_quorum {
                    break;
                }
                if attempt == 0 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
            if !matched_quorum {
                return Err(WalletError::InvalidResponse(format!(
                    "melt quote {} failed >= M ({threshold}) distinct guardian cross-check",
                    quote.quote_id
                )));
            }
        }

        let melt_amount = quote
            .amount_grains
            .checked_add(quote.fee_reserve_grains)
            .ok_or_else(|| WalletError::InvalidArgument("melt_amount overflow".into()))?;

        let selected = self.select_unspent_bearer_notes(fed_id, melt_amount, &info)?;
        let in_tree_id = selected[0].tree_id;
        let out_tree_id = info.trees.active_tree_id;
        let total_in: u64 = selected.iter().map(|n| n.amount).sum();
        let change_grains = total_in - melt_amount;

        let mut input_note_ids = Vec::with_capacity(selected.len());
        let mut input_nullifiers = Vec::with_capacity(selected.len());
        for n in &selected {
            input_note_ids.push(n.id.clone());
            input_nullifiers.push(n.nullifier()?);
        }

        let mut out_commitments = Vec::new();
        let mut recovery_hints = Vec::new();
        let mut pending_change_notes = Vec::new();

        if change_grains > 0 {
            let change_counter = self.data.counters.allocate_next(fed_id, out_tree_id)?;
            let change_secret =
                derive_note_secret(&self.master_seed, fed_id, out_tree_id, change_counter);
            let change_note_id = compute_note_id(&change_secret);
            let change_cm = compute_commitment(
                fed_id,
                out_tree_id,
                change_grains,
                &BEARER_LOCK_HASH,
                &change_note_id,
            )?;
            let change_hint =
                encrypt_recovery_hint(&change_secret, change_grains, &BEARER_LOCK_HASH)?;
            out_commitments.push(change_cm);
            recovery_hints.push(change_hint);
            pending_change_notes.push(PendingOutputNote {
                fed_id: *fed_id,
                tree_id: out_tree_id,
                amount: change_grains,
                lock_hash: BEARER_LOCK_HASH,
                secret: *change_secret,
                hd_counter: change_counter,
            });
        }

        // C2: On Path B (`use_refund_note`), encrypt a nonce-safe 68-byte `refund_recovery_hint`
        // for the exact Path-B refund note amount (`melt_amount`) and commit it into `bind_digest`!
        let (refund_note_id_opt, refund_lock_hash_opt, refund_recovery_hint, pending_refund_note) =
            if use_refund_note {
                let rf_counter = self.data.counters.allocate_next(fed_id, out_tree_id)?;
                let rf_secret =
                    derive_note_secret(&self.master_seed, fed_id, out_tree_id, rf_counter);
                let rf_note_id = compute_note_id(&rf_secret);
                let rf_hint = encrypt_recovery_hint(&rf_secret, melt_amount, &BEARER_LOCK_HASH)?;
                (
                    Some(rf_note_id),
                    Some(BEARER_LOCK_HASH),
                    Some(rf_hint),
                    Some(PendingOutputNote {
                        fed_id: *fed_id,
                        tree_id: out_tree_id,
                        amount: melt_amount,
                        lock_hash: BEARER_LOCK_HASH,
                        secret: *rf_secret,
                        hd_counter: rf_counter,
                    }),
                )
            } else {
                (None, None, None, None)
            };

        let request_id = random_request_id("melt");
        let bind_digest = compute_melt_bind_digest_with_refund(
            &request_id,
            &quote.quote_id,
            addr_ver,
            &addr_hash,
            quote.amount_grains,
            &refund_note_id_opt.unwrap_or([0u8; 32]),
            &refund_lock_hash_opt.unwrap_or(BEARER_LOCK_HASH),
            &recovery_hints,
            refund_recovery_hint.as_ref(),
        );

        // C1: WAL persist-before-broadcast — mark inputs `PendingMelt` & `fsync` `PendingMeltRecord`
        // BEFORE proving or calling `client.melt(...)`!
        let input_set: BTreeSet<&str> = input_note_ids.iter().map(String::as_str).collect();
        for n in &mut self.data.notes {
            if input_set.contains(n.id.as_str()) {
                n.state = WalletNoteState::PendingMelt {
                    quote_id: quote.quote_id.clone(),
                };
            }
        }
        self.data.pending_melts.insert(
            quote.quote_id.clone(),
            PendingMeltRecord {
                quote_id: quote.quote_id.clone(),
                request_id,
                fed_id: *fed_id,
                in_tree_id,
                out_tree_id,
                target_address: target_address.to_string(),
                amount_grains: quote.amount_grains,
                fee_reserve_grains: quote.fee_reserve_grains,
                input_note_ids,
                input_nullifiers,
                pending_change_notes,
                pending_refund_note,
                refund_note_id: refund_note_id_opt,
                refund_lock_hash: refund_lock_hash_opt,
                refund_recovery_hint,
                out_commitments,
                bind_digest,
                recovery_hints,
                submitted: false,
                state: MeltState::Unpaid,
                l1_txid: None,
            },
        );
        self.save()?;

        self.execute_pending_melt(&quote.quote_id).await
    }

    /// Execute or idempotently retry a persisted write-ahead `PendingMeltRecord`.
    pub async fn execute_pending_melt(&mut self, quote_id: &str) -> WalletResult<MeltSubmission> {
        let rec = self
            .data
            .pending_melts
            .get(quote_id)
            .cloned()
            .ok_or_else(|| {
                WalletError::InvalidArgument(format!("unknown pending melt {quote_id}"))
            })?;
        let fed_id = rec.fed_id;
        let melt_amount = rec
            .amount_grains
            .checked_add(rec.fee_reserve_grains)
            .ok_or_else(|| WalletError::InvalidArgument("melt_amount overflow".into()))?;

        let mut selected = Vec::with_capacity(rec.input_note_ids.len());
        for id in &rec.input_note_ids {
            let note = self
                .data
                .notes
                .iter()
                .find(|n| n.id == *id)
                .cloned()
                .ok_or_else(|| {
                    WalletError::Storage(format!("missing input note {id} for melt {quote_id}"))
                })?;
            selected.push(note);
        }

        let (input_witnesses, nullifiers, in_lock_hashes, anchor_root) = self
            .prepare_input_witnesses(&fed_id, rec.in_tree_id, &selected)
            .await?;

        let out_witnesses: Vec<OutputNoteWitness> = rec
            .pending_change_notes
            .iter()
            .map(|c| OutputNoteWitness {
                out_note_id: compute_note_id(&c.secret),
                out_amount: c.amount,
                out_lock_hash: c.lock_hash,
            })
            .collect();
        let change_grains: u64 = rec.pending_change_notes.iter().map(|c| c.amount).sum();

        let pub_inputs = SwapMeltPublicInputs {
            federation_id: fed_id,
            in_tree_id: rec.in_tree_id,
            out_tree_id: rec.out_tree_id,
            anchor_root,
            nullifiers: nullifiers.clone(),
            out_commitments: rec.out_commitments.clone(),
            in_lock_hashes: in_lock_hashes.clone(),
            melt_amount,
            fee: 0,
            bind_digest: rec.bind_digest,
        };
        let witness = SwapMeltWitness {
            inputs: input_witnesses,
            outputs: out_witnesses,
        };

        let proof = prove_blocking(pub_inputs, witness).await?;
        let melt_req = MeltRequest {
            request_id: rec.request_id.clone(),
            quote_id: rec.quote_id.clone(),
            in_tree_id: rec.in_tree_id,
            out_tree_id: rec.out_tree_id,
            anchor_root,
            nullifiers,
            out_commitments: rec.out_commitments.clone(),
            in_lock_hashes,
            fee: 0,
            bind_digest: rec.bind_digest,
            stark_proof_b64: BASE64_STD.encode(proof.as_bytes()),
            lock_witnesses: Vec::new(),
            refund_note_id: rec.refund_note_id,
            refund_lock_hash: rec.refund_lock_hash,
            recovery_hints: rec.recovery_hints.clone(),
            refund_recovery_hint: rec.refund_recovery_hint.clone(),
        };

        let client = self.client_for(&fed_id)?;
        let resp = match client.melt(&melt_req).await {
            Ok(r) => r,
            Err(err @ WalletError::Api { status: 409, .. }) => {
                // If a concurrent clone already finalized spending these input nullifiers on a
                // different quote, clear our stale unsubmitted `PendingMeltRecord` immediately so
                // `pending_melt_grains` is never left inflated, while still returning the 409.
                let _ = self
                    .try_reconcile_conflicted_unsubmitted_melt(&fed_id, &rec)
                    .await;
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        let quote = client.get_melt_quote(&rec.quote_id).await?;

        if let Some(m) = self.data.pending_melts.get_mut(quote_id) {
            m.submitted = true;
            m.state = resp.state;
            m.l1_txid = resp.l1_txid;
        }
        self.save()?;

        Ok(MeltSubmission {
            quote,
            response: resp,
            melt_amount_grains: melt_amount,
            fee_reserve_grains: rec.fee_reserve_grains,
            change_grains,
        })
    }

    /// Poll a submitted melt quote and reconcile local wallet state on `CONFIRMED`, `REFUNDED`,
    /// or `EXPIRED` (supporting both Path A clean un-spend and Path B BFT refund-note mint,
    /// requiring `>= M` guardian agreement on terminal states when `N > 1`, strict Path-A/B
    /// invariants, subtree verification BEFORE marking inputs `Spent`, and WAL rollback on
    /// quorum `404`/`Expired` + `UNSPENT` nullifiers per H7!).
    pub async fn poll_melt(&mut self, fed_id: &Hash32, quote_id: &str) -> WalletResult<MeltQuote> {
        let client = self.client_for(fed_id)?;
        let fed_key = hex::encode(fed_id);
        let threshold = self
            .data
            .federations
            .get(&fed_key)
            .ok_or_else(|| WalletError::UnknownFederation(fed_key.clone()))?
            .info
            .custody
            .threshold as usize;

        let pending_rec = self.data.pending_melts.get(quote_id).cloned();

        enum MeltPollOutcome {
            QuorumNotFound,
            TerminalVerified(MeltQuote),
            NonTerminal(MeltQuote),
        }

        let outcome = if client.urls().len() == 1 {
            match client.get_melt_quote_at(quote_id, 0).await {
                Ok(q) => {
                    if q.quote_id != quote_id {
                        return Err(WalletError::InvalidResponse(format!(
                            "melt quote response quote_id {:?} does not match requested {:?}",
                            q.quote_id, quote_id
                        )));
                    }
                    if matches!(
                        q.state,
                        MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
                    ) {
                        MeltPollOutcome::TerminalVerified(q)
                    } else {
                        MeltPollOutcome::NonTerminal(q)
                    }
                }
                Err(WalletError::Api { status: 404, .. }) => MeltPollOutcome::QuorumNotFound,
                Err(e) => return Err(e),
            }
        } else {
            let mut set = tokio::task::JoinSet::new();
            for idx in 0..client.urls().len() {
                let c = client.clone();
                let qid = quote_id.to_string();
                set.spawn(async move { c.get_melt_quote_at(&qid, idx).await });
            }

            #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
            enum TerminalKey {
                Confirmed {
                    l1_txid: Option<Hash32>,
                    change_leaf_indices: Vec<u32>,
                    refund_leaf_index: Option<u32>,
                },
                Refunded {
                    change_leaf_indices: Vec<u32>,
                    refund_leaf_index: Option<u32>,
                },
                Expired,
            }

            let mut terminal_counts: BTreeMap<TerminalKey, (usize, MeltQuote)> = BTreeMap::new();
            let mut non_terminal_quotes: Vec<MeltQuote> = Vec::new();
            let mut valid_responses = 0usize;
            let mut not_found_count = 0usize;
            let mut last_err: Option<WalletError> = None;
            let mut early_outcome: Option<MeltPollOutcome> = None;

            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok(Ok(q)) if q.quote_id == quote_id => {
                        valid_responses += 1;
                        let key_opt = match q.state {
                            MeltState::Confirmed => Some(TerminalKey::Confirmed {
                                l1_txid: q.l1_txid,
                                change_leaf_indices: q.change_leaf_indices.clone(),
                                refund_leaf_index: q.refund_leaf_index,
                            }),
                            MeltState::Refunded => Some(TerminalKey::Refunded {
                                change_leaf_indices: q.change_leaf_indices.clone(),
                                refund_leaf_index: q.refund_leaf_index,
                            }),
                            MeltState::Expired => Some(TerminalKey::Expired),
                            _ => None,
                        };
                        if let Some(tk) = key_opt {
                            let entry = terminal_counts.entry(tk).or_insert((0, q));
                            entry.0 += 1;
                            if entry.0 >= threshold {
                                early_outcome =
                                    Some(MeltPollOutcome::TerminalVerified(entry.1.clone()));
                                break;
                            }
                        } else {
                            non_terminal_quotes.push(q);
                        }
                    }
                    Ok(Ok(q)) => {
                        last_err = Some(WalletError::InvalidResponse(format!(
                            "melt quote response quote_id {:?} != {:?}",
                            q.quote_id, quote_id
                        )));
                    }
                    Ok(Err(WalletError::Api { status: 404, .. })) => {
                        not_found_count += 1;
                        if not_found_count >= threshold {
                            early_outcome = Some(MeltPollOutcome::QuorumNotFound);
                            break;
                        }
                    }
                    Ok(Err(e)) => {
                        last_err = Some(e);
                    }
                    Err(e) => {
                        last_err = Some(WalletError::Transport(format!(
                            "poll_melt task join error: {e}"
                        )));
                    }
                }
            }

            if let Some(eo) = early_outcome {
                eo
            } else if valid_responses + not_found_count < threshold {
                return Err(last_err.unwrap_or_else(|| {
                    WalletError::Transport(format!(
                        "insufficient guardians responded to poll_melt for {quote_id} (< threshold {threshold})"
                    ))
                }));
            } else if let Some(q) = non_terminal_quotes.into_iter().next() {
                MeltPollOutcome::NonTerminal(q)
            } else {
                return Err(WalletError::InvalidResponse(format!(
                    "guardians disagree on terminal melt state for {quote_id} (< threshold {threshold} agreement)"
                )));
            }
        };

        let quote = match outcome {
            MeltPollOutcome::QuorumNotFound => {
                if let Some(rec) = &pending_rec {
                    let _ = self.try_rollback_pending_melt(fed_id, rec).await?;
                }
                return Err(WalletError::Api {
                    status: 404,
                    code: 404,
                    detail: format!("melt quote {quote_id} not found across guardian quorum"),
                });
            }
            MeltPollOutcome::NonTerminal(q) => {
                if let Some(m) = self.data.pending_melts.get_mut(quote_id) {
                    if !matches!(
                        m.state,
                        MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
                    ) {
                        m.state = q.state;
                        if q.l1_txid.is_some() {
                            m.l1_txid = q.l1_txid;
                        }
                    }
                }
                self.save()?;
                return Ok(q);
            }
            MeltPollOutcome::TerminalVerified(q) => q,
        };

        let Some(rec) = pending_rec else {
            return Ok(quote);
        };

        match quote.state {
            MeltState::Confirmed if rec.state != MeltState::Confirmed => {
                // H7: Strict Confirmed invariants: must carry l1_txid, no refund_leaf_index,
                // and exact change_leaf_indices length. Verify ALL change subtrees BEFORE mutating!
                if quote.l1_txid.is_none() {
                    return Err(WalletError::InvalidResponse(
                        "confirmed melt quote missing l1_txid".into(),
                    ));
                }
                if quote.refund_leaf_index.is_some() {
                    return Err(WalletError::InvalidResponse(
                        "confirmed melt quote unexpectedly contains refund_leaf_index".into(),
                    ));
                }
                if quote.change_leaf_indices.len() != rec.pending_change_notes.len() {
                    return Err(WalletError::InvalidResponse(format!(
                        "confirmed melt quote returned {} change_leaf_indices, expected {}",
                        quote.change_leaf_indices.len(),
                        rec.pending_change_notes.len()
                    )));
                }

                let mut verified_changes = Vec::with_capacity(rec.pending_change_notes.len());
                for (pending, &leaf_idx) in rec
                    .pending_change_notes
                    .iter()
                    .zip(quote.change_leaf_indices.iter())
                {
                    let cm = compute_commitment(
                        &pending.fed_id,
                        pending.tree_id,
                        pending.amount,
                        &pending.lock_hash,
                        &compute_note_id(&pending.secret),
                    )?;
                    let (path, root) = self
                        .fetch_verified_path_via_subtree(
                            &pending.fed_id,
                            pending.tree_id,
                            leaf_idx,
                            &cm,
                        )
                        .await?;
                    verified_changes.push((pending, leaf_idx, path, root));
                }

                let ids: BTreeSet<&str> = rec.input_note_ids.iter().map(String::as_str).collect();
                for n in &mut self.data.notes {
                    if ids.contains(n.id.as_str()) {
                        n.state = WalletNoteState::Spent;
                    }
                }
                for (pending, leaf_idx, path, root) in verified_changes {
                    let already_present = self.data.notes.iter().any(|n| {
                        n.fed_id == pending.fed_id
                            && n.tree_id == pending.tree_id
                            && n.leaf_index == leaf_idx
                    });
                    if !already_present {
                        let note_id = self.data.allocate_local_id("note");
                        self.data.notes.push(WalletNote {
                            id: note_id,
                            fed_id: pending.fed_id,
                            tree_id: pending.tree_id,
                            leaf_index: leaf_idx,
                            amount: pending.amount,
                            lock_hash: pending.lock_hash,
                            lock_desc: None,
                            secret: pending.secret,
                            hd_counter: Some(pending.hd_counter),
                            state: WalletNoteState::Unspent,
                            cached_path: Some(path),
                            cached_anchor_root: Some(root),
                        });
                    }
                }
            }
            MeltState::Refunded if rec.state != MeltState::Refunded => {
                // H7: Enforce strict Path-A vs Path-B invariants BEFORE mutating any local notes!
                match &rec.pending_refund_note {
                    None => {
                        // Path A (Clean Un-spend): MUST NOT have refund_leaf_index or change_leaf_indices!
                        if quote.refund_leaf_index.is_some() {
                            return Err(WalletError::InvalidResponse(
                                "Path-A melt received Refunded with unexpected refund_leaf_index"
                                    .into(),
                            ));
                        }
                        if !quote.change_leaf_indices.is_empty() {
                            return Err(WalletError::InvalidResponse(format!(
                                "Path-A melt received Refunded with {} unexpected change_leaf_indices",
                                quote.change_leaf_indices.len()
                            )));
                        }
                        let ids: BTreeSet<&str> =
                            rec.input_note_ids.iter().map(String::as_str).collect();
                        for n in &mut self.data.notes {
                            if ids.contains(n.id.as_str()) {
                                n.state = WalletNoteState::Unspent;
                            }
                        }
                    }
                    Some(rf) => {
                        // Path B (Refund Note Mint): MUST have refund_leaf_index AND exact change_leaf_indices len!
                        let refund_leaf = quote.refund_leaf_index.ok_or_else(|| {
                            WalletError::InvalidResponse(
                                "Path-B melt received Refunded without refund_leaf_index".into(),
                            )
                        })?;
                        if quote.change_leaf_indices.len() != rec.pending_change_notes.len() {
                            return Err(WalletError::InvalidResponse(format!(
                                "Path-B refunded melt returned {} change_leaf_indices, expected {}",
                                quote.change_leaf_indices.len(),
                                rec.pending_change_notes.len()
                            )));
                        }

                        // Verify refund leaf AND all change leaves via subtree BEFORE mutating inputs!
                        let rf_cm = compute_commitment(
                            &rf.fed_id,
                            rf.tree_id,
                            rf.amount,
                            &rf.lock_hash,
                            &compute_note_id(&rf.secret),
                        )?;
                        let (rf_path, rf_root) = self
                            .fetch_verified_path_via_subtree(
                                &rf.fed_id,
                                rf.tree_id,
                                refund_leaf,
                                &rf_cm,
                            )
                            .await?;

                        let mut verified_changes =
                            Vec::with_capacity(rec.pending_change_notes.len());
                        for (pending, &leaf_idx) in rec
                            .pending_change_notes
                            .iter()
                            .zip(quote.change_leaf_indices.iter())
                        {
                            let cm = compute_commitment(
                                &pending.fed_id,
                                pending.tree_id,
                                pending.amount,
                                &pending.lock_hash,
                                &compute_note_id(&pending.secret),
                            )?;
                            let (path, root) = self
                                .fetch_verified_path_via_subtree(
                                    &pending.fed_id,
                                    pending.tree_id,
                                    leaf_idx,
                                    &cm,
                                )
                                .await?;
                            verified_changes.push((pending, leaf_idx, path, root));
                        }

                        // All subtree verifications succeeded — atomically mark inputs Spent & add notes.
                        let ids: BTreeSet<&str> =
                            rec.input_note_ids.iter().map(String::as_str).collect();
                        for n in &mut self.data.notes {
                            if ids.contains(n.id.as_str()) {
                                n.state = WalletNoteState::Spent;
                            }
                        }
                        let rf_exists = self.data.notes.iter().any(|n| {
                            n.fed_id == rf.fed_id
                                && n.tree_id == rf.tree_id
                                && n.leaf_index == refund_leaf
                        });
                        if !rf_exists {
                            let note_id = self.data.allocate_local_id("note");
                            self.data.notes.push(WalletNote {
                                id: note_id,
                                fed_id: rf.fed_id,
                                tree_id: rf.tree_id,
                                leaf_index: refund_leaf,
                                amount: rf.amount,
                                lock_hash: rf.lock_hash,
                                lock_desc: None,
                                secret: rf.secret,
                                hd_counter: Some(rf.hd_counter),
                                state: WalletNoteState::Unspent,
                                cached_path: Some(rf_path),
                                cached_anchor_root: Some(rf_root),
                            });
                        }
                        for (pending, leaf_idx, path, root) in verified_changes {
                            let already_present = self.data.notes.iter().any(|n| {
                                n.fed_id == pending.fed_id
                                    && n.tree_id == pending.tree_id
                                    && n.leaf_index == leaf_idx
                            });
                            if !already_present {
                                let note_id = self.data.allocate_local_id("note");
                                self.data.notes.push(WalletNote {
                                    id: note_id,
                                    fed_id: pending.fed_id,
                                    tree_id: pending.tree_id,
                                    leaf_index: leaf_idx,
                                    amount: pending.amount,
                                    lock_hash: pending.lock_hash,
                                    lock_desc: None,
                                    secret: pending.secret,
                                    hd_counter: Some(pending.hd_counter),
                                    state: WalletNoteState::Unspent,
                                    cached_path: Some(path),
                                    cached_anchor_root: Some(root),
                                });
                            }
                        }
                    }
                }
            }
            MeltState::Expired
                if rec.state != MeltState::Expired
                    && self.try_rollback_pending_melt(fed_id, &rec).await? =>
            {
                // H7 WAL rollback: quorum confirmed Expired AND quorum `/v1/checkstate`
                // confirmed all input nullifiers are UNSPENT -> PendingMelt rolled back.
                return Ok(quote);
            }
            _ => {}
        }

        if let Some(m) = self.data.pending_melts.get_mut(quote_id) {
            m.state = quote.state;
            m.l1_txid = quote.l1_txid;
        }
        self.save()?;
        Ok(quote)
    }

    /// Roll back a `PendingMeltRecord` and restore its input notes to `Unspent` ONLY if
    /// quorum-verified `/v1/checkstate` confirms ALL input nullifiers are `UNSPENT` (H7).
    async fn try_rollback_pending_melt(
        &mut self,
        fed_id: &Hash32,
        rec: &PendingMeltRecord,
    ) -> WalletResult<bool> {
        let mut nfs = rec.input_nullifiers.clone();
        if nfs.is_empty() {
            for id in &rec.input_note_ids {
                if let Some(note) = self.data.notes.iter().find(|n| n.id == *id) {
                    nfs.push(note.nullifier()?);
                }
            }
        }
        if nfs.is_empty() {
            return Ok(false);
        }
        let states = match self.checkstate_private(fed_id, rec.in_tree_id, &nfs).await {
            Ok(s) => s,
            Err(_) => return Ok(false),
        };
        if !states.iter().all(|&s| s == NullifierState::Unspent) {
            return Ok(false);
        }
        let ids: BTreeSet<&str> = rec.input_note_ids.iter().map(String::as_str).collect();
        for n in &mut self.data.notes {
            if ids.contains(n.id.as_str()) {
                n.state = WalletNoteState::Unspent;
            }
        }
        self.data.pending_melts.remove(&rec.quote_id);
        self.save()?;
        Ok(true)
    }

    async fn try_rollback_if_quote_gone_or_expired(
        &mut self,
        fed_id: &Hash32,
        rec: &PendingMeltRecord,
    ) -> WalletResult<bool> {
        let client = self.client_for(fed_id)?;
        let fed_key = hex::encode(fed_id);
        let threshold = self
            .data
            .federations
            .get(&fed_key)
            .ok_or_else(|| WalletError::UnknownFederation(fed_key.clone()))?
            .info
            .custody
            .threshold as usize;

        let gone_or_expired = if client.urls().len() == 1 {
            match client.get_melt_quote_at(&rec.quote_id, 0).await {
                Ok(q) => q.state == MeltState::Expired,
                Err(WalletError::Api { status: 404, .. }) => true,
                Err(_) => false,
            }
        } else {
            let mut set = tokio::task::JoinSet::new();
            for idx in 0..client.urls().len() {
                let c = client.clone();
                let qid = rec.quote_id.clone();
                set.spawn(async move { c.get_melt_quote_at(&qid, idx).await });
            }
            let mut confirm_count = 0usize;
            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok(Ok(q)) if q.quote_id == rec.quote_id && q.state == MeltState::Expired => {
                        confirm_count += 1;
                    }
                    Ok(Err(WalletError::Api { status: 404, .. })) => {
                        confirm_count += 1;
                    }
                    _ => {}
                }
                if confirm_count >= threshold {
                    break;
                }
            }
            confirm_count >= threshold
        };

        if gone_or_expired {
            self.try_rollback_pending_melt(fed_id, rec).await
        } else {
            Ok(false)
        }
    }

    /// Reconcile an unsubmitted `PendingMeltRecord` whose submission hit `409 Conflict` (e.g.
    /// cloned wallet concurrently spent the same notes in another melt/swap).
    ///
    /// - If quorum `get_melt_quote` shows OUR quote actually progressed past `Unpaid` (dropped HTTP
    ///   response after commit), marks `submitted = true` and returns `Ok(false)` so the caller
    ///   proceeds to `poll_melt`.
    /// - If quorum `get_melt_quote` confirms OUR quote is still `Unpaid`, `Expired`, or `404` AND
    ///   quorum `/v1/checkstate` definitively resolves every input (`Spent`/`Pruned`/`Unspent`)
    ///   with at least one already `Spent`/`Pruned` elsewhere, marks `Spent`/`Pruned` inputs
    ///   `Spent`, restores any still-`Unspent` inputs to `Unspent`, removes the stale
    ///   `PendingMeltRecord`, and returns `Ok(true)`. If any input is still `Pending` or lacks
    ///   quorum agreement, keeps the record intact for the next `recover_pending` so no note is
    ///   ever orphaned in `PendingMelt`.
    async fn try_reconcile_conflicted_unsubmitted_melt(
        &mut self,
        fed_id: &Hash32,
        rec: &PendingMeltRecord,
    ) -> WalletResult<bool> {
        let client = self.client_for(fed_id)?;
        let fed_key = hex::encode(fed_id);
        let threshold = self
            .data
            .federations
            .get(&fed_key)
            .ok_or_else(|| WalletError::UnknownFederation(fed_key.clone()))?
            .info
            .custody
            .threshold as usize;

        enum QuoteStatus {
            NeverSubmitted,
            AlreadySubmitted(MeltState),
            Unknown,
        }

        let status = if client.urls().len() == 1 {
            match client.get_melt_quote_at(&rec.quote_id, 0).await {
                Ok(q) if q.quote_id == rec.quote_id => match q.state {
                    MeltState::Unpaid | MeltState::Expired => QuoteStatus::NeverSubmitted,
                    other => QuoteStatus::AlreadySubmitted(other),
                },
                Err(WalletError::Api { status: 404, .. }) => QuoteStatus::NeverSubmitted,
                _ => QuoteStatus::Unknown,
            }
        } else {
            let mut set = tokio::task::JoinSet::new();
            for idx in 0..client.urls().len() {
                let c = client.clone();
                let qid = rec.quote_id.clone();
                set.spawn(async move { c.get_melt_quote_at(&qid, idx).await });
            }
            let mut never_count = 0usize;
            let mut submitted_count = 0usize;
            let mut submitted_state = MeltState::Pending;
            let mut resolved = QuoteStatus::Unknown;
            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok(Ok(q)) if q.quote_id == rec.quote_id => match q.state {
                        MeltState::Unpaid | MeltState::Expired => never_count += 1,
                        other => {
                            submitted_count += 1;
                            submitted_state = other;
                        }
                    },
                    Ok(Err(WalletError::Api { status: 404, .. })) => never_count += 1,
                    _ => {}
                }
                if never_count >= threshold {
                    resolved = QuoteStatus::NeverSubmitted;
                    break;
                }
                if submitted_count >= threshold {
                    resolved = QuoteStatus::AlreadySubmitted(submitted_state);
                    break;
                }
            }
            resolved
        };

        match status {
            QuoteStatus::AlreadySubmitted(st) => {
                if let Some(m) = self.data.pending_melts.get_mut(&rec.quote_id) {
                    m.submitted = true;
                    m.state = st;
                    self.save()?;
                }
                return Ok(false);
            }
            QuoteStatus::Unknown => return Ok(false),
            QuoteStatus::NeverSubmitted => {}
        }

        let mut note_nf_pairs: Vec<(String, Hash32)> = Vec::with_capacity(rec.input_note_ids.len());
        if rec.input_nullifiers.len() == rec.input_note_ids.len()
            && !rec.input_nullifiers.is_empty()
        {
            for (id, &nf) in rec.input_note_ids.iter().zip(&rec.input_nullifiers) {
                note_nf_pairs.push((id.clone(), nf));
            }
        } else {
            for id in &rec.input_note_ids {
                if let Some(note) = self.data.notes.iter().find(|n| n.id == *id) {
                    note_nf_pairs.push((id.clone(), note.nullifier()?));
                }
            }
        }
        if note_nf_pairs.is_empty() {
            return Ok(false);
        }

        let nfs: Vec<Hash32> = note_nf_pairs.iter().map(|(_, nf)| *nf).collect();
        let states = match self
            .checkstate_quorum_agreed(fed_id, rec.in_tree_id, &nfs)
            .await
        {
            Ok(s) => s,
            Err(_) => return Ok(false),
        };

        let any_spent_elsewhere = states
            .iter()
            .any(|s| matches!(s, Some(NullifierState::Spent | NullifierState::Pruned)));
        let all_resolved = states.iter().all(|s| {
            matches!(
                s,
                Some(NullifierState::Spent | NullifierState::Pruned | NullifierState::Unspent)
            )
        });
        if !any_spent_elsewhere || !all_resolved {
            return Ok(false);
        }

        for ((note_id, _), st) in note_nf_pairs.iter().zip(states.iter()) {
            if let Some(note) = self.data.notes.iter_mut().find(|n| n.id == *note_id) {
                match st {
                    Some(NullifierState::Spent | NullifierState::Pruned) => {
                        note.state = WalletNoteState::Spent;
                    }
                    Some(NullifierState::Unspent) => {
                        note.state = WalletNoteState::Unspent;
                    }
                    _ => unreachable!("all_resolved verified every input"),
                }
            }
        }
        self.data.pending_melts.remove(&rec.quote_id);
        self.save()?;
        Ok(true)
    }

    // -----------------------------------------------------------------------
    // Crash Recovery (`recover_pending`)
    // -----------------------------------------------------------------------

    /// Resume and reconcile all interrupted write-ahead operations (`PendingSend`, `PendingMelt`,
    /// `PendingReceive`, and `PendingMint`) after a process crash or dropped HTTP connection.
    pub async fn recover_pending(&mut self) -> WalletResult<RecoverySummary> {
        let mut summary = RecoverySummary::default();

        // 1. Resume interrupted sends (`PendingSendRecord`).
        let send_ids: Vec<String> = self.data.pending_sends.keys().cloned().collect();
        for req_id in send_ids {
            match self.resume_pending_send(&req_id).await {
                Ok(res) => summary.recovered_sends.push(res),
                Err(e) => summary.errors.push(format!("send {req_id}: {e}")),
            }
        }

        // 2. Resume interrupted mints (`PendingMintQuoteRecord` with allocated counter or Paid).
        let mint_candidates: Vec<(Hash32, String)> = self
            .data
            .pending_mint_quotes
            .values()
            .filter(|pq| {
                pq.allocated_counter.is_some()
                    && !matches!(
                        pq.quote.state,
                        MintQuoteState::Expired | MintQuoteState::DoubleSpendDetected
                    )
            })
            .map(|pq| (pq.fed_id, pq.quote.quote_id.clone()))
            .collect();
        for (fed_id, qid) in mint_candidates {
            match self.mint(&fed_id, &qid).await {
                Ok((_note, _resp)) => summary.recovered_mints.push(qid),
                Err(e) => summary.errors.push(format!("mint {qid}: {e}")),
            }
        }

        // 2b. Discover and mint any newly `PAID` primary quotes as well as any `PAID` supplemental
        //     quotes (`additional_quote_ids`) on tracked primary quotes (from top-ups or auto-split
        //     oversized deposits), using read-only quorum polls to avoid per-quote disk saves.
        let primary_quote_refs: Vec<(String, Hash32, u64)> = {
            let mut seen = BTreeSet::new();
            let mut out = Vec::new();
            for (qid, pq) in &self.data.pending_mint_quotes {
                if !qid.contains("_ext_") && seen.insert(qid.clone()) {
                    out.push((qid.clone(), pq.fed_id, pq.quote.monitor_until_unix));
                }
            }
            for (qid, r) in &self.data.recent_issued_mint_quotes {
                if !qid.contains("_ext_") && seen.insert(qid.clone()) {
                    out.push((qid.clone(), r.fed_id, r.monitor_until_unix));
                }
            }
            out
        };
        let mut stale_issued_refs = Vec::new();
        let mut dirty_mint_cleanup = false;
        for (primary_qid, fed_id, monitor_until_unix) in primary_quote_refs {
            let fed_key = hex::encode(fed_id);
            let Some(fed_rec) = self.data.federations.get(&fed_key) else {
                stale_issued_refs.push(primary_qid);
                continue;
            };
            if fed_rec.info.epoch_timestamp > monitor_until_unix && monitor_until_unix > 0 {
                stale_issued_refs.push(primary_qid);
                continue;
            }
            let primary_quote = match self.fetch_mint_quote_quorum(&fed_id, &primary_qid).await {
                Ok(q) => q,
                Err(WalletError::Api { status: 404, .. }) => {
                    stale_issued_refs.push(primary_qid);
                    continue;
                }
                Err(_) => continue,
            };
            if primary_quote.state == MintQuoteState::Paid {
                match self
                    .mint_exact_with_quote(&fed_id, primary_quote.clone())
                    .await
                {
                    Ok((_note, _resp)) => summary.recovered_mints.push(primary_qid.clone()),
                    Err(e) => summary.errors.push(format!("mint {primary_qid}: {e}")),
                }
            } else if primary_quote.state == MintQuoteState::Issued
                && self
                    .data
                    .pending_mint_quotes
                    .get(&primary_qid)
                    .is_some_and(|r| r.allocated_counter.is_none())
            {
                self.data.pending_mint_quotes.remove(&primary_qid);
                dirty_mint_cleanup = true;
            }
            for sup_id in &primary_quote.additional_quote_ids {
                let Ok(sup) = self.fetch_mint_quote_quorum(&fed_id, sup_id).await else {
                    continue;
                };
                let sup_has_alloc = self
                    .data
                    .pending_mint_quotes
                    .get(sup_id)
                    .and_then(|r| r.allocated_counter)
                    .is_some();
                if sup.state == MintQuoteState::Paid
                    || (sup.state == MintQuoteState::Issued && sup_has_alloc)
                {
                    match self.mint_exact_with_quote(&fed_id, sup).await {
                        Ok((_note, _resp)) => summary.recovered_mints.push(sup_id.clone()),
                        Err(e) => summary.errors.push(format!("mint {sup_id}: {e}")),
                    }
                } else if sup.state == MintQuoteState::Issued
                    && self.data.pending_mint_quotes.remove(sup_id).is_some()
                {
                    dirty_mint_cleanup = true;
                }
            }
        }
        if !stale_issued_refs.is_empty() || dirty_mint_cleanup {
            for k in stale_issued_refs {
                self.data.recent_issued_mint_quotes.remove(&k);
            }
            let _ = self.save();
        }

        // 3. Resume interrupted receives (`PendingReceiveRecord` with stored `token_str`),
        //    reconciling `409 Conflict` via quorum `/v1/checkstate` + `/v1/restore` so a raced or
        //    parameter-conflicted swap never permanently wedges the wallet at balance 0 (#5).
        let rx_records: Vec<(String, PendingReceiveRecord)> = self
            .data
            .pending_receives
            .iter()
            .filter(|(_, r)| !r.token_str.is_empty())
            .map(|(k, r)| (k.clone(), r.clone()))
            .collect();
        for (key, rec) in rx_records {
            let res = match rec.mode {
                PendingReceiveMode::Plain => self.receive(&rec.token_str).await,
                PendingReceiveMode::HtlcClaim { preimage } => {
                    self.htlc_claim(&rec.token_str, preimage).await
                }
                PendingReceiveMode::Refund => self.htlc_refund(&rec.token_str).await,
            };
            match res {
                Ok((note, _)) => summary.recovered_receives.push(note.id),
                Err(WalletError::Api { status: 409, .. }) => {
                    match self.reconcile_conflicted_pending_receive(&key, &rec).await {
                        Ok(recovered_ids) => {
                            summary.recovered_receives.extend(recovered_ids);
                        }
                        Err(e2) => summary.errors.push(format!("receive {key}: {e2}")),
                    }
                }
                Err(e) => summary.errors.push(format!("receive {key}: {e}")),
            }
        }

        // 4. Resume unsubmitted melts & poll in-flight melts (`PendingMeltRecord`).
        let melt_items: Vec<(Hash32, String, bool, MeltState)> = self
            .data
            .pending_melts
            .values()
            .filter(|m| {
                !matches!(
                    m.state,
                    MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
                )
            })
            .map(|m| (m.fed_id, m.quote_id.clone(), m.submitted, m.state))
            .collect();
        for (fed_id, qid, submitted, _st) in melt_items {
            if !submitted {
                // Fast-path pre-check BEFORE burning CPU on a STARK proof: if a concurrent clone
                // already finalized spending these nullifiers elsewhere, or if our own quote
                // actually committed on a dropped HTTP response, reconcile immediately!
                if let Some(rec) = self.data.pending_melts.get(&qid).cloned() {
                    if self
                        .try_reconcile_conflicted_unsubmitted_melt(&fed_id, &rec)
                        .await
                        .unwrap_or(false)
                    {
                        summary.recovered_melts.push(qid.clone());
                        continue;
                    }
                    if self
                        .data
                        .pending_melts
                        .get(&qid)
                        .is_some_and(|m| m.submitted)
                    {
                        // Our quote actually committed earlier (dropped HTTP response); record it
                        // as recovered and proceed straight to `poll_melt`.
                        summary.recovered_melts.push(qid.clone());
                    } else if self
                        .try_rollback_if_quote_gone_or_expired(&fed_id, &rec)
                        .await
                        .unwrap_or(false)
                    {
                        summary.recovered_melts.push(qid.clone());
                        continue;
                    } else {
                        match self.execute_pending_melt(&qid).await {
                            Ok(_) => summary.recovered_melts.push(qid.clone()),
                            Err(e) => {
                                if !self.data.pending_melts.contains_key(&qid) {
                                    summary.recovered_melts.push(qid.clone());
                                    continue;
                                }
                                if let Some(rec2) = self.data.pending_melts.get(&qid).cloned() {
                                    if matches!(e, WalletError::Api { status: 409, .. }) {
                                        if self
                                            .try_reconcile_conflicted_unsubmitted_melt(
                                                &fed_id, &rec2,
                                            )
                                            .await
                                            .unwrap_or(false)
                                        {
                                            summary.recovered_melts.push(qid.clone());
                                            continue;
                                        }
                                        if self
                                            .data
                                            .pending_melts
                                            .get(&qid)
                                            .is_some_and(|m| m.submitted)
                                        {
                                            summary.recovered_melts.push(qid.clone());
                                            // Proceed to `poll_melt` below.
                                        } else {
                                            summary.errors.push(format!("melt submit {qid}: {e}"));
                                            continue;
                                        }
                                    } else if self
                                        .try_rollback_if_quote_gone_or_expired(&fed_id, &rec2)
                                        .await
                                        .unwrap_or(false)
                                    {
                                        summary.recovered_melts.push(qid.clone());
                                        continue;
                                    } else {
                                        summary.errors.push(format!("melt submit {qid}: {e}"));
                                        continue;
                                    }
                                } else {
                                    summary.errors.push(format!("melt submit {qid}: {e}"));
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
            match self.poll_melt(&fed_id, &qid).await {
                Ok(q) => {
                    if matches!(
                        q.state,
                        MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
                    ) && !summary.recovered_melts.contains(&qid)
                    {
                        summary.recovered_melts.push(qid);
                    }
                }
                Err(WalletError::Api { status: 404, .. })
                    if !self.data.pending_melts.contains_key(&qid) =>
                {
                    if !summary.recovered_melts.contains(&qid) {
                        summary.recovered_melts.push(qid);
                    }
                }
                Err(e) => summary.errors.push(format!("melt poll {qid}: {e}")),
            }
        }

        Ok(summary)
    }

    /// Reconcile a `PendingReceiveRecord` that returned `409 Conflict` on retry (#5):
    /// 1. Quorum-verify via `/v1/checkstate` whether the token's primary input nullifier is
    ///    already `Spent` or `Pruned`.
    /// 2. Run `/v1/restore` across this wallet's HD counters for the federation to discover and
    ///    import any unspent on-chain note that landed from a raced/interrupted swap.
    /// 3. Once the input nullifier is confirmed `Spent`/`Pruned`, remove the stale
    ///    `PendingReceiveRecord` so `recover_pending()` converges cleanly instead of looping 409.
    async fn reconcile_conflicted_pending_receive(
        &mut self,
        pending_rx_key: &str,
        rec: &PendingReceiveRecord,
    ) -> WalletResult<Vec<String>> {
        let token = TokenV1::decode_string(&rec.token_str)?;
        let fed_id = token.fed_id;
        let first_note = token.notes.first().ok_or_else(|| {
            WalletError::InvalidArgument("pending receive token has no notes".into())
        })?;
        let in_tree_id = first_note.tree_id;
        let lock_hash = match &first_note.lock_desc {
            Some(raw) => LockDescriptor::from_bytes(raw)?.lock_hash(),
            None => BEARER_LOCK_HASH,
        };
        let cm = compute_commitment(
            &fed_id,
            in_tree_id,
            first_note.amount,
            &lock_hash,
            &compute_note_id(&first_note.secret),
        )?;
        let nf0 = compute_nullifier(&fed_id, in_tree_id, &cm, &first_note.secret);

        let states = self
            .checkstate_quorum_agreed(&fed_id, in_tree_id, &[nf0])
            .await?;
        let is_spent = matches!(
            states.first().copied().flatten(),
            Some(NullifierState::Spent | NullifierState::Pruned)
        );
        if !is_spent {
            return Err(WalletError::Api {
                status: 409,
                code: 409,
                detail:
                    "swap returned 409 conflict while input nullifier is not quorum-confirmed SPENT"
                        .into(),
            });
        }

        let before_ids: BTreeSet<String> = self.data.notes.iter().map(|n| n.id.clone()).collect();
        let peek = self.data.counters.peek(&fed_id, rec.out_tree_id);
        let gap_limit = peek.max(rec.hd_counter).saturating_add(16).max(32);
        let _ = self.restore_federation(&fed_id, gap_limit).await?;

        self.data.pending_receives.remove(pending_rx_key);
        self.save()?;

        let new_ids: Vec<String> = self
            .data
            .notes
            .iter()
            .filter(|n| !before_ids.contains(&n.id))
            .map(|n| n.id.clone())
            .collect();
        Ok(new_ids)
    }

    // -----------------------------------------------------------------------
    // Privacy-Preserving `/v1/restore` & `/v1/checkstate` (§6.5 & §8.5)
    // -----------------------------------------------------------------------

    /// Internal quorum-verified `/v1/checkstate` helper (H9):
    /// - When `N == 1`, queries the single gateway with padded/shuffled decoys.
    /// - When `N > 1`, queries distinct guardians concurrently (generating an INDEPENDENT
    ///   padded/shuffled batch per guardian to preserve §8.5 privacy) and returns `Some(state)`
    ///   ONLY when `>= M` distinct guardians agree on that state (or `Spent | Pruned`), and
    ///   `None` on split votes so callers never wipe local notes or accept spoofed `UNSPENT`.
    async fn checkstate_quorum_agreed(
        &self,
        fed_id: &Hash32,
        tree_id: u32,
        real_nullifiers: &[Hash32],
    ) -> WalletResult<Vec<Option<NullifierState>>> {
        if real_nullifiers.is_empty() {
            return Ok(Vec::new());
        }
        let client = self.client_for(fed_id)?;
        let fed_key = hex::encode(fed_id);
        let threshold = self
            .data
            .federations
            .get(&fed_key)
            .ok_or_else(|| WalletError::UnknownFederation(fed_key.clone()))?
            .info
            .custody
            .threshold as usize;
        let num_guardians = client.urls().len();
        let mut results = vec![None; real_nullifiers.len()];

        let max_real_per_chunk = MAX_CHECKSTATE_BATCH - CHECKSTATE_PADDING_MULTIPLE;
        let mut offset = 0usize;
        while offset < real_nullifiers.len() {
            let end = (offset + max_real_per_chunk).min(real_nullifiers.len());
            let slice = &real_nullifiers[offset..end];

            if num_guardians == 1 {
                let (padded, real_positions) = build_padded_checkstate_batch(slice);
                let padded_len = padded.len();
                let resp = client
                    .check_state_at(
                        &CheckStateRequest {
                            tree_id,
                            nullifiers: padded,
                        },
                        0,
                    )
                    .await?;
                if resp.states.len() != padded_len {
                    return Err(WalletError::InvalidResponse(format!(
                        "checkstate returned {} states, expected {padded_len}",
                        resp.states.len()
                    )));
                }
                for (local_i, &pos) in real_positions.iter().enumerate() {
                    results[offset + local_i] = resp.states.get(pos).copied();
                }
            } else {
                let mut set = tokio::task::JoinSet::new();
                for idx in 0..num_guardians {
                    let c = client.clone();
                    let (padded, real_positions) = build_padded_checkstate_batch(slice);
                    let padded_len = padded.len();
                    set.spawn(async move {
                        let resp = c
                            .check_state_at(
                                &CheckStateRequest {
                                    tree_id,
                                    nullifiers: padded,
                                },
                                idx,
                            )
                            .await?;
                        if resp.states.len() != padded_len {
                            return Err(WalletError::InvalidResponse(format!(
                                "guardian {idx} checkstate returned {} states, expected {padded_len}",
                                resp.states.len()
                            )));
                        }
                        let mut extracted = Vec::with_capacity(real_positions.len());
                        for pos in real_positions {
                            extracted.push(resp.states[pos]);
                        }
                        Ok(extracted)
                    });
                }

                // Per-nullifier vote counts: [Unspent, Pending, Spent, Pruned].
                let mut counts = vec![[0usize; 4]; slice.len()];
                let mut responded = 0usize;
                let mut last_err: Option<WalletError> = None;

                while let Some(joined) = set.join_next().await {
                    match joined {
                        Ok(Ok(extracted)) => {
                            responded += 1;
                            for (i, st) in extracted.into_iter().enumerate() {
                                let slot = match st {
                                    NullifierState::Unspent => 0,
                                    NullifierState::Pending => 1,
                                    NullifierState::Spent => 2,
                                    NullifierState::Pruned => 3,
                                };
                                counts[i][slot] += 1;
                            }
                            if responded >= threshold
                                && counts.iter().all(|c| {
                                    c[0] >= threshold
                                        || c[1] >= threshold
                                        || c[2] >= threshold
                                        || c[3] >= threshold
                                        || (c[2] + c[3]) >= threshold
                                })
                            {
                                break;
                            }
                        }
                        Ok(Err(e)) => {
                            last_err = Some(e);
                        }
                        Err(e) => {
                            last_err = Some(WalletError::Transport(format!(
                                "checkstate task join error: {e}"
                            )));
                        }
                    }
                }

                if responded < threshold {
                    return Err(last_err.unwrap_or_else(|| {
                        WalletError::Transport(format!(
                            "insufficient guardians responded to /v1/checkstate ({responded} < threshold {threshold})"
                        ))
                    }));
                }

                for (local_i, c) in counts.into_iter().enumerate() {
                    results[offset + local_i] = if c[0] >= threshold {
                        Some(NullifierState::Unspent)
                    } else if c[1] >= threshold {
                        Some(NullifierState::Pending)
                    } else if c[2] >= threshold {
                        Some(NullifierState::Spent)
                    } else if c[3] >= threshold {
                        Some(NullifierState::Pruned)
                    } else if c[2] + c[3] >= threshold {
                        Some(NullifierState::Spent)
                    } else {
                        None
                    };
                }
            }

            offset = end;
        }
        Ok(results)
    }

    /// Execute a padded, shuffled, quorum-verified `/v1/checkstate` query per SIP-0002 §8.5
    /// and H9 (padding with random 32-byte decoys to minimum 32 and multiples of 32 independently
    /// per guardian, requiring `>= M` distinct guardians to agree when `N > 1`).
    pub async fn checkstate_private(
        &self,
        fed_id: &Hash32,
        tree_id: u32,
        real_nullifiers: &[Hash32],
    ) -> WalletResult<Vec<NullifierState>> {
        let agreed = self
            .checkstate_quorum_agreed(fed_id, tree_id, real_nullifiers)
            .await?;
        agreed
            .into_iter()
            .map(|opt| {
                opt.ok_or_else(|| {
                    WalletError::InvalidResponse(
                        "checkstate failed to reach >= M distinct guardian quorum agreement".into(),
                    )
                })
            })
            .collect()
    }

    /// Deterministically restore all unspent seed-derived notes for `fed_id` using padded,
    /// shuffled `/v1/restore` batches (multiples of 64) queried across `>= (N - M + 1)` distinct
    /// guardians and unioned per window, and quorum-verified `/v1/checkstate` batches (multiples
    /// of 32), skipping corrupt/unverifiable hints cleanly (M7/H9) and strictly advancing
    /// monotonic HD counters (`max + 1 + 16`)!
    pub async fn restore_federation(
        &mut self,
        fed_id: &Hash32,
        gap_limit: u32,
    ) -> WalletResult<RestoreSummary> {
        let info = self.sync_federation(fed_id).await?;
        let client = self.client_for(fed_id)?;
        let num_guardians = client.urls().len();
        let threshold = info.custody.threshold as usize;
        let min_restore_guardians = if num_guardians == 1 {
            1
        } else {
            (info.custody.guardians_total as usize)
                .saturating_sub(threshold)
                .saturating_add(1)
                .max(1)
        };

        let mut tree_ids: Vec<u32> = info.trees.retired_trees.iter().map(|t| t.tree_id).collect();
        if !tree_ids.contains(&info.trees.active_tree_id) {
            tree_ids.push(info.trees.active_tree_id);
        }
        tree_ids.sort_unstable();

        let mut existing_cms: BTreeSet<(u32, u32)> = self
            .data
            .notes
            .iter()
            .filter(|n| n.fed_id == *fed_id)
            .map(|n| (n.tree_id, n.leaf_index))
            .collect();

        let mut total_hints_found = 0usize;
        let mut unspent_notes_restored = 0usize;
        let mut restored_balance_grains = 0u64;
        let mut next_counters = BTreeMap::new();

        for &tree_id in &tree_ids {
            let mut next_scan_counter = 0u32;
            let mut consecutive_misses = 0u32;
            let mut max_discovered_counter: Option<u32> = None;

            let mut seen_candidates: BTreeSet<(u32, u32)> = BTreeSet::new();
            let mut candidates: Vec<(u32, Hash32, u32, u64, Hash32, Hash32)> = Vec::new();

            while consecutive_misses < gap_limit {
                let window_size = 64u32.min(gap_limit.saturating_sub(consecutive_misses).max(1));
                let mut tag_to_counter: BTreeMap<HintTag, (u32, Hash32)> = BTreeMap::new();
                let mut real_tags = Vec::with_capacity(window_size as usize);

                for offset in 0..window_size {
                    let c = next_scan_counter.saturating_add(offset);
                    let secret = derive_note_secret(&self.master_seed, fed_id, tree_id, c);
                    let tag = scruple_cash_core::derive_hint_tag(&secret);
                    tag_to_counter.insert(tag, (c, *secret));
                    real_tags.push(tag);
                }

                // H9: Query `/v1/restore` across >= (N - M + 1) distinct guardians (up to M)
                // with independent padded/shuffled decoy batches and union decrypted hints!
                let mut union_hints = Vec::new();
                if num_guardians == 1 {
                    let padded_tags = build_padded_restore_batch(&real_tags);
                    let resp = client
                        .restore_at(
                            &RestoreRequest {
                                hint_tags: padded_tags,
                            },
                            0,
                        )
                        .await?;
                    union_hints.extend(resp.hints);
                } else {
                    let mut set = tokio::task::JoinSet::new();
                    for idx in 0..num_guardians {
                        let c = client.clone();
                        let padded_tags = build_padded_restore_batch(&real_tags);
                        set.spawn(async move {
                            c.restore_at(
                                &RestoreRequest {
                                    hint_tags: padded_tags,
                                },
                                idx,
                            )
                            .await
                        });
                    }
                    let mut responded = 0usize;
                    let mut last_err: Option<WalletError> = None;
                    while let Some(joined) = set.join_next().await {
                        match joined {
                            Ok(Ok(resp)) => {
                                responded += 1;
                                union_hints.extend(resp.hints);
                                if responded >= threshold {
                                    break;
                                }
                            }
                            Ok(Err(e)) => {
                                last_err = Some(e);
                            }
                            Err(e) => {
                                last_err = Some(WalletError::Transport(format!(
                                    "restore task join error: {e}"
                                )));
                            }
                        }
                    }
                    if responded < min_restore_guardians {
                        return Err(last_err.unwrap_or_else(|| {
                            WalletError::Transport(format!(
                                "insufficient guardians responded to /v1/restore ({responded} < required {min_restore_guardians})"
                            ))
                        }));
                    }
                }

                let mut matched_counters = BTreeSet::new();
                for entry in union_hints {
                    if entry.tree_id != tree_id {
                        continue;
                    }
                    if let Some(&(counter, secret)) = tag_to_counter.get(&entry.tag) {
                        if let Ok(pt) = decrypt_recovery_hint(&secret, &entry.ciphertext) {
                            if !seen_candidates.insert((counter, entry.leaf_index)) {
                                continue;
                            }
                            let note_id = compute_note_id(&secret);
                            if let Ok(cm) = compute_commitment(
                                fed_id,
                                tree_id,
                                pt.amount,
                                &pt.lock_hash,
                                &note_id,
                            ) {
                                let nf = compute_nullifier(fed_id, tree_id, &cm, &secret);
                                matched_counters.insert(counter);
                                max_discovered_counter = Some(
                                    max_discovered_counter
                                        .map(|m| m.max(counter))
                                        .unwrap_or(counter),
                                );
                                total_hints_found += 1;
                                candidates.push((
                                    counter,
                                    secret,
                                    entry.leaf_index,
                                    pt.amount,
                                    pt.lock_hash,
                                    nf,
                                ));
                            }
                        }
                    }
                }

                for offset in 0..window_size {
                    let c = next_scan_counter.saturating_add(offset);
                    if matched_counters.contains(&c) {
                        consecutive_misses = 0;
                    } else {
                        consecutive_misses += 1;
                    }
                }
                next_scan_counter = next_scan_counter.saturating_add(window_size);
            }

            if let Some(max_c) = max_discovered_counter {
                let next_c = self.data.counters.record_restored_max(
                    fed_id,
                    tree_id,
                    max_c,
                    MonotonicCounterTracker::RESTORE_SAFETY_MARGIN,
                )?;
                next_counters.insert(tree_id, next_c);
            } else {
                next_counters.insert(tree_id, self.data.counters.peek(fed_id, tree_id));
            }

            if !candidates.is_empty() {
                let nfs: Vec<Hash32> = candidates.iter().map(|c| c.5).collect();
                let states = self.checkstate_quorum_agreed(fed_id, tree_id, &nfs).await?;

                for ((counter, secret, leaf_index, amount, lock_hash, _nf), nf_state) in
                    candidates.into_iter().zip(states)
                {
                    // H9: Only skip a recovered candidate when >= M guardians agree it is
                    // Spent/Pruned/Pending (a single lying guardian cannot hide unspent notes!).
                    if matches!(
                        nf_state,
                        Some(
                            NullifierState::Spent
                                | NullifierState::Pruned
                                | NullifierState::Pending
                        )
                    ) {
                        continue;
                    }
                    if existing_cms.contains(&(tree_id, leaf_index)) {
                        continue;
                    }
                    let Ok(cm) = compute_commitment(
                        fed_id,
                        tree_id,
                        amount,
                        &lock_hash,
                        &compute_note_id(&secret),
                    ) else {
                        eprintln!(
                            "[scruple-cash] warning: skipping invalid restored hint commitment at tree {tree_id} leaf {leaf_index}"
                        );
                        continue;
                    };
                    // M7: Skip/warn on a single corrupt or unverifiable candidate hint instead of
                    // aborting the entire restore!
                    let (path, root) = match self
                        .fetch_verified_path_via_subtree(fed_id, tree_id, leaf_index, &cm)
                        .await
                    {
                        Ok(pr) => pr,
                        Err(err) => {
                            eprintln!(
                                "[scruple-cash] warning: skipping unverifiable restored hint at tree {tree_id} leaf {leaf_index}: {err}"
                            );
                            continue;
                        }
                    };
                    existing_cms.insert((tree_id, leaf_index));
                    let note_id = self.data.allocate_local_id("note");
                    self.data.notes.push(WalletNote {
                        id: note_id,
                        fed_id: *fed_id,
                        tree_id,
                        leaf_index,
                        amount,
                        lock_hash,
                        lock_desc: None,
                        secret,
                        hd_counter: Some(counter),
                        state: WalletNoteState::Unspent,
                        cached_path: Some(path),
                        cached_anchor_root: Some(root),
                    });
                    unspent_notes_restored += 1;
                    restored_balance_grains = restored_balance_grains.saturating_add(amount);
                }
            }
        }

        self.save()?;
        Ok(RestoreSummary {
            federation_id: hex::encode(fed_id),
            trees_scanned: tree_ids,
            total_hints_found,
            unspent_notes_restored,
            restored_balance_grains,
            next_counters,
        })
    }

    /// Refresh local unspent note states against the federation via quorum-verified padded
    /// `/v1/checkstate`, marking a local note `Spent` ONLY when `>= M` distinct guardians agree
    /// on `Spent` or `Pruned` (H9).
    pub async fn sync_note_states(&mut self, fed_id: &Hash32) -> WalletResult<usize> {
        let mut by_tree: BTreeMap<u32, Vec<(usize, Hash32)>> = BTreeMap::new();
        for (idx, n) in self.data.notes.iter().enumerate() {
            if n.fed_id == *fed_id && n.state == WalletNoteState::Unspent {
                let nf = n.nullifier()?;
                by_tree.entry(n.tree_id).or_default().push((idx, nf));
            }
        }
        let mut marked_spent = 0usize;
        for (tree_id, items) in by_tree {
            let nfs: Vec<Hash32> = items.iter().map(|(_, nf)| *nf).collect();
            let states = self.checkstate_quorum_agreed(fed_id, tree_id, &nfs).await?;
            for ((note_idx, _), st) in items.into_iter().zip(states) {
                if matches!(st, Some(NullifierState::Spent | NullifierState::Pruned)) {
                    self.data.notes[note_idx].state = WalletNoteState::Spent;
                    marked_spent += 1;
                }
            }
        }
        if marked_spent > 0 {
            self.save()?;
        }
        Ok(marked_spent)
    }

    /// Automatically migrate unspent notes in `RETIRED` trees into `active_tree_id` via cross-tree
    /// STARK `/v1/swap` per SIP-0002 §5.3, sorting descending and batching large + small notes so
    /// dust notes piggyback cleanly above `swap_fee_grains` (M12).
    pub async fn migrate_retired_notes(&mut self, fed_id: &Hash32) -> WalletResult<usize> {
        self.sync_note_states(fed_id).await?;
        let info = self.sync_federation(fed_id).await?;
        let active_tree_id = info.trees.active_tree_id;
        let retired_ids: BTreeSet<u32> =
            info.trees.retired_trees.iter().map(|t| t.tree_id).collect();
        let swap_fee = info.fees.swap_fee_grains;
        if swap_fee > MAX_REASONABLE_SWAP_FEE_GRAINS {
            return Err(WalletError::InvalidResponse(format!(
                "swap_fee_grains {swap_fee} exceeds client safety ceiling {MAX_REASONABLE_SWAP_FEE_GRAINS}"
            )));
        }

        let mut migrated_count = 0usize;
        for &in_tree_id in &retired_ids {
            loop {
                let mut pool: Vec<WalletNote> = self
                    .data
                    .notes
                    .iter()
                    .filter(|n| {
                        n.fed_id == *fed_id
                            && n.tree_id == in_tree_id
                            && n.state == WalletNoteState::Unspent
                            && n.lock_hash == BEARER_LOCK_HASH
                    })
                    .cloned()
                    .collect();
                if pool.is_empty() {
                    break;
                }
                // M12: Sort descending by amount; take largest note first and pack smallest notes
                // alongside it (up to MAX_SWAP_INPUTS = 4) so dust notes get swept cleanly!
                pool.sort_by_key(|n| std::cmp::Reverse(n.amount));
                let mut batch = Vec::with_capacity(MAX_SWAP_INPUTS);
                batch.push(pool.remove(0));
                while batch.len() < MAX_SWAP_INPUTS && !pool.is_empty() {
                    // Take from the smallest end so dust notes ride with larger notes.
                    batch.push(pool.pop().unwrap());
                }

                let total_in: u64 = batch.iter().map(|n| n.amount).sum();
                if total_in <= swap_fee {
                    // Even the largest remaining notes combined cannot cover `swap_fee_grains`.
                    break;
                }
                let out_amount = total_in - swap_fee;
                let (input_witnesses, nullifiers, in_lock_hashes, anchor_root) = self
                    .prepare_input_witnesses(fed_id, in_tree_id, &batch)
                    .await?;

                let counter = self.data.counters.allocate_next(fed_id, active_tree_id)?;
                self.save()?;
                let new_secret =
                    derive_note_secret(&self.master_seed, fed_id, active_tree_id, counter);
                let new_note_id = compute_note_id(&new_secret);
                let new_cm = compute_commitment(
                    fed_id,
                    active_tree_id,
                    out_amount,
                    &BEARER_LOCK_HASH,
                    &new_note_id,
                )?;
                let hint = encrypt_recovery_hint(&new_secret, out_amount, &BEARER_LOCK_HASH)?;

                let request_id = random_request_id("migrate");
                let recovery_hints = vec![hint];
                let bind_digest = compute_swap_bind_digest(&request_id, &recovery_hints);

                let pub_inputs = SwapMeltPublicInputs {
                    federation_id: *fed_id,
                    in_tree_id,
                    out_tree_id: active_tree_id,
                    anchor_root,
                    nullifiers: nullifiers.clone(),
                    out_commitments: vec![new_cm],
                    in_lock_hashes: in_lock_hashes.clone(),
                    melt_amount: 0,
                    fee: swap_fee,
                    bind_digest,
                };
                let witness = SwapMeltWitness {
                    inputs: input_witnesses,
                    outputs: vec![OutputNoteWitness {
                        out_note_id: new_note_id,
                        out_amount,
                        out_lock_hash: BEARER_LOCK_HASH,
                    }],
                };
                let proof = prove_blocking(pub_inputs, witness).await?;
                let swap_resp = self
                    .client_for(fed_id)?
                    .swap(&SwapRequest {
                        request_id: request_id.clone(),
                        in_tree_id,
                        out_tree_id: active_tree_id,
                        anchor_root,
                        nullifiers,
                        out_commitments: vec![new_cm],
                        in_lock_hashes,
                        fee: swap_fee,
                        bind_digest,
                        stark_proof_b64: BASE64_STD.encode(proof.as_bytes()),
                        lock_witnesses: Vec::new(),
                        recovery_hints,
                    })
                    .await?;
                verify_swap_response(&info, &swap_resp, 1, &request_id, active_tree_id)?;

                let leaf_idx = *swap_resp.leaf_indices.first().ok_or_else(|| {
                    WalletError::InvalidResponse("migrate swap response missing leaf_index".into())
                })?;
                let (path, root) = self
                    .fetch_verified_path_via_subtree(fed_id, active_tree_id, leaf_idx, &new_cm)
                    .await?;

                let spent_ids: BTreeSet<String> = batch.iter().map(|n| n.id.clone()).collect();
                for n in &mut self.data.notes {
                    if spent_ids.contains(&n.id) {
                        n.state = WalletNoteState::Spent;
                    }
                }
                let note_id = self.data.allocate_local_id("note");
                self.data.notes.push(WalletNote {
                    id: note_id,
                    fed_id: *fed_id,
                    tree_id: active_tree_id,
                    leaf_index: leaf_idx,
                    amount: out_amount,
                    lock_hash: BEARER_LOCK_HASH,
                    lock_desc: None,
                    secret: *new_secret,
                    hd_counter: Some(counter),
                    state: WalletNoteState::Unspent,
                    cached_path: Some(path),
                    cached_anchor_root: Some(root),
                });
                self.save()?;
                migrated_count += batch.len();
            }
        }
        Ok(migrated_count)
    }

    // -----------------------------------------------------------------------
    // Post-Quantum BLAKE3 + SQIsign HTLC Helpers (§7.1)
    // -----------------------------------------------------------------------

    /// Generate a fresh HTLC invoice `(preimage, htlc_digest, receiver_pk)` and persist the
    /// preimage locally so the wallet can claim incoming HTLC notes.
    pub fn htlc_create_invoice(
        &mut self,
        amount_grains: u64,
    ) -> WalletResult<(HtlcInvoice, Hash32)> {
        self.htlc_create_invoice_inner(None, amount_grains)
    }

    /// Generate a fresh HTLC invoice bound to a specific `fed_id` (enforced on claim per C8).
    pub fn htlc_create_invoice_for_federation(
        &mut self,
        fed_id: &Hash32,
        amount_grains: u64,
    ) -> WalletResult<(HtlcInvoice, Hash32)> {
        self.htlc_create_invoice_inner(Some(hex::encode(fed_id)), amount_grains)
    }

    fn htlc_create_invoice_inner(
        &mut self,
        fed_id: Option<String>,
        amount_grains: u64,
    ) -> WalletResult<(HtlcInvoice, Hash32)> {
        if amount_grains == 0 {
            return Err(WalletError::InvalidArgument(
                "HTLC invoice amount must be >= 1 grain".into(),
            ));
        }
        let mut preimage = [0u8; 32];
        OsRng.fill_bytes(&mut preimage);
        let htlc_digest = compute_htlc_digest(&preimage);
        let receiver_pk = self.sqisign_pubkey();

        self.data.htlc_secrets.insert(
            hex::encode(htlc_digest),
            HtlcSecretRecord {
                htlc_digest,
                preimage,
                amount_grains,
                fed_id,
            },
        );
        self.save()?;

        let invoice = HtlcInvoice {
            amount_grains,
            htlc_digest_hex: hex::encode(htlc_digest),
            receiver_pk_hex: hex::encode(receiver_pk),
        };
        Ok((invoice, preimage))
    }

    /// Create a post-quantum BLAKE3 + SQIsign HTLC note on `fed_id` locked to
    /// `(htlc_digest, receiver_pk, locktime = attested_epoch_timestamp + locktime_offset_secs, refund_pk = self.sqisign_pubkey())`.
    /// Rejects `locktime_offset_secs == 0` to prevent accidental permanent lockup (C9).
    pub async fn htlc_create_note(
        &mut self,
        fed_id: &Hash32,
        amount_grains: u64,
        htlc_digest: Hash32,
        receiver_pk: [u8; PK_LEN],
        locktime_offset_secs: u64,
        memo: &str,
    ) -> WalletResult<(SendResult, HtlcLock)> {
        if locktime_offset_secs == 0 {
            return Err(WalletError::InvalidArgument(
                "HTLC locktime_offset_secs must be > 0 to prevent permanent lockup".into(),
            ));
        }
        let _info = self.sync_federation(fed_id).await?;
        let attested_ts = self.attested_epoch_timestamp(fed_id)?;
        let locktime = attested_ts
            .checked_add(locktime_offset_secs)
            .ok_or_else(|| WalletError::InvalidArgument("HTLC locktime overflow".into()))?;
        let refund_pk = self.sqisign_pubkey();
        let htlc_lock = HtlcLock {
            htlc_digest,
            receiver_pk,
            locktime,
            refund_pk,
        };
        let send_res = self
            .send_with_lock(
                fed_id,
                amount_grains,
                memo,
                Some(LockDescriptor::Htlc(htlc_lock.clone())),
            )
            .await?;
        Ok((send_res, htlc_lock))
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    fn select_unspent_bearer_notes(
        &self,
        fed_id: &Hash32,
        target_grains: u64,
        info: &FederationInfo,
    ) -> WalletResult<Vec<WalletNote>> {
        let mut by_tree: BTreeMap<u32, Vec<WalletNote>> = BTreeMap::new();
        for n in &self.data.notes {
            if n.fed_id == *fed_id
                && n.state == WalletNoteState::Unspent
                && n.lock_hash == BEARER_LOCK_HASH
            {
                by_tree.entry(n.tree_id).or_default().push(n.clone());
            }
        }

        let mut tree_order: Vec<u32> = info.trees.retired_trees.iter().map(|t| t.tree_id).collect();
        tree_order.push(info.trees.active_tree_id);
        for &tid in by_tree.keys() {
            if !tree_order.contains(&tid) {
                tree_order.push(tid);
            }
        }

        let mut total_available = 0u64;
        for tid in tree_order {
            let Some(mut notes) = by_tree.remove(&tid) else {
                continue;
            };
            let tree_sum: u64 = notes.iter().map(|n| n.amount).sum();
            total_available = total_available.saturating_add(tree_sum);

            if let Some(best_single) = notes
                .iter()
                .filter(|n| n.amount >= target_grains)
                .min_by_key(|n| n.amount)
                .cloned()
            {
                return Ok(vec![best_single]);
            }

            notes.sort_by_key(|a| std::cmp::Reverse(a.amount));
            let mut chosen = Vec::new();
            let mut sum = 0u64;
            for n in notes.into_iter().take(MAX_SWAP_INPUTS) {
                sum = sum.saturating_add(n.amount);
                chosen.push(n);
                if sum >= target_grains {
                    return Ok(chosen);
                }
            }
        }

        Err(WalletError::InsufficientBalance {
            needed: target_grains,
            available: total_available,
        })
    }

    async fn prepare_input_witnesses(
        &mut self,
        fed_id: &Hash32,
        in_tree_id: u32,
        selected: &[WalletNote],
    ) -> WalletResult<(Vec<InputNoteWitness>, Vec<Hash32>, Vec<Hash32>, Hash32)> {
        let client = self.client_for(fed_id)?;
        let fed_key = hex::encode(fed_id);
        let info = self
            .data
            .federations
            .get(&fed_key)
            .ok_or_else(|| WalletError::UnknownFederation(fed_key.clone()))?
            .info
            .clone();

        let mut last_err = None;
        for _attempt in 0..SUBTREE_SYNC_MAX_ATTEMPTS {
            let root_resp = client.merkle_root(in_tree_id).await?;
            verify_merkle_root_response(&info, &root_resp)?;
            let anchor_root = root_resp.anchor_root;

            let mut bucket_cache: BTreeMap<u32, MerkleSubtreeResponse> = BTreeMap::new();
            let mut witnesses = Vec::with_capacity(selected.len());
            let mut nullifiers = Vec::with_capacity(selected.len());
            let mut lock_hashes = Vec::with_capacity(selected.len());
            let mut mismatch = false;

            for note in selected {
                let cm = note.commitment()?;
                let nf = note.nullifier()?;
                let bucket_index = note.leaf_index / SUBTREE_BUCKET_SIZE;

                if let std::collections::btree_map::Entry::Vacant(e) =
                    bucket_cache.entry(bucket_index)
                {
                    let sub_key = FederationRecord::subtree_key(in_tree_id, bucket_index);
                    let cached = self
                        .data
                        .federations
                        .get(&fed_key)
                        .and_then(|r| r.cached_subtrees.get(&sub_key))
                        .filter(|s| s.anchor_root == anchor_root)
                        .cloned();
                    let sub = match cached {
                        Some(s) => s,
                        None => {
                            let fresh = client.merkle_subtree(in_tree_id, bucket_index).await?;
                            if fresh.anchor_root == anchor_root {
                                if let Some(rec) = self.data.federations.get_mut(&fed_key) {
                                    rec.cached_subtrees.insert(sub_key, fresh.clone());
                                }
                            }
                            fresh
                        }
                    };
                    e.insert(sub);
                }

                let subtree = &bucket_cache[&bucket_index];
                match verify_and_extract_subtree_path(
                    &info,
                    subtree,
                    Some(&root_resp),
                    note.leaf_index,
                    &cm,
                ) {
                    Ok(path) => {
                        witnesses.push(InputNoteWitness {
                            secret: note.secret,
                            amount: note.amount,
                            leaf_index: note.leaf_index,
                            merkle_path: path.as_array()?,
                        });
                        nullifiers.push(nf);
                        lock_hashes.push(note.lock_hash);
                    }
                    Err(err @ WalletError::InvalidSubtree(_)) => {
                        last_err = Some(err);
                        mismatch = true;
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }

            if !mismatch {
                return Ok((witnesses, nullifiers, lock_hashes, anchor_root));
            }
        }

        Err(last_err.unwrap_or_else(|| {
            WalletError::InvalidSubtree("failed to fetch consistent input Merkle subtrees".into())
        }))
    }
}

async fn fetch_attested_latest_root_with_client(
    client: &FederationClient,
    info: &FederationInfo,
) -> WalletResult<MerkleRootResponse> {
    let tree_id = info.trees.active_tree_id;
    let n_urls = client.urls().len();
    if n_urls == 1 {
        let root_resp = client.merkle_root_at(tree_id, 0).await?;
        verify_merkle_root_response(info, &root_resp)?;
        if root_resp.tree_id != tree_id {
            return Err(WalletError::InvalidAttestation(format!(
                "merkle root tree_id {} != active_tree_id {tree_id}",
                root_resp.tree_id
            )));
        }
        if root_resp.state != TreeState::Active {
            return Err(WalletError::InvalidAttestation(format!(
                "active tree {tree_id} root response has non-Active state {:?}",
                root_resp.state
            )));
        }
        return Ok(root_resp);
    }

    let threshold = info.custody.threshold as usize;
    let min_honest = (info.custody.guardians_total as usize)
        .saturating_sub(threshold)
        .saturating_add(1)
        .max(1);

    let mut valid_roots: Vec<MerkleRootResponse> = Vec::new();
    let mut last_err: Option<WalletError> = None;

    // On a freshly-bootstrapped Epoch-0 distributed cluster, probing all N guardians concurrently
    // causes N simultaneous lazy `AdvanceClock` BFT rounds. Probe sequentially (starting with
    // guardian index `1 % n_urls`, the Epoch-1 leader under round-robin `(epoch_seq + view) % N`,
    // to avoid an extra follower->leader forward hop) until one guardian commits Epoch 1 with
    // `>= M` ML-DSA-65 sigs, then verify across `>= (N - M + 1)` distinct guardians!
    if info.epoch_id == 0 {
        for offset in 0..n_urls {
            let idx = (1 + offset) % n_urls;
            match client.merkle_root_at(tree_id, idx).await {
                Ok(root_resp)
                    if root_resp.tree_id == tree_id
                        && root_resp.state == TreeState::Active
                        && verify_merkle_root_response(info, &root_resp).is_ok() =>
                {
                    // Allow peers briefly to finish async Phase-3 `commit-qc` finalization.
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    break;
                }
                Ok(_) | Err(_) => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }

    for attempt in 0..5usize {
        valid_roots.clear();
        let mut set = tokio::task::JoinSet::new();
        for idx in 0..n_urls {
            let c = client.clone();
            set.spawn(async move { c.merkle_root_at(tree_id, idx).await });
        }

        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(root_resp)) => {
                    if root_resp.tree_id != tree_id || root_resp.state != TreeState::Active {
                        last_err = Some(WalletError::InvalidAttestation(format!(
                            "merkle root response invalid tree_id/state: tree_id={}, state={:?}",
                            root_resp.tree_id, root_resp.state
                        )));
                        continue;
                    }
                    if let Err(e) = verify_merkle_root_response(info, &root_resp) {
                        last_err = Some(e);
                        continue;
                    }
                    valid_roots.push(root_resp);
                    if valid_roots.len() >= threshold {
                        break;
                    }
                }
                Ok(Err(e)) => {
                    last_err = Some(e);
                }
                Err(e) => {
                    last_err = Some(WalletError::Transport(format!(
                        "merkle_root task join error: {e}"
                    )));
                }
            }
        }

        if valid_roots.len() >= min_honest {
            break;
        }
        if attempt + 1 < 5 {
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    }

    if valid_roots.len() < min_honest {
        return Err(last_err.unwrap_or_else(|| {
            WalletError::InvalidAttestation(format!(
                "valid attested root responses {} < required N - M + 1 ({min_honest})",
                valid_roots.len()
            ))
        }));
    }

    let best = valid_roots
        .into_iter()
        .max_by_key(|r| (r.epoch_id, r.epoch_timestamp))
        .expect("valid_roots is non-empty");
    Ok(best)
}

fn derive_receive_request_id(
    master_seed: &[u8; 64],
    fed_id: &Hash32,
    out_tree_id: u32,
    counter: u32,
    nf0: &Hash32,
) -> String {
    let secret = derive_note_secret(master_seed, fed_id, out_tree_id, counter);
    let note_id = compute_note_id(&secret);
    let mut h = blake3::Hasher::new();
    h.update(b"scruple-wallet-receive-req-v1");
    h.update(nf0);
    h.update(&note_id);
    format!("rx_{}", hex::encode(&h.finalize().as_bytes()[..12]))
}

fn mint_quote_state_rank(state: MintQuoteState) -> u8 {
    match state {
        MintQuoteState::Issued => 5,
        MintQuoteState::Paid => 4,
        MintQuoteState::SeenMempool => 3,
        MintQuoteState::Unpaid => 2,
        MintQuoteState::Expired => 1,
        MintQuoteState::DoubleSpendDetected => 0,
    }
}

fn is_tree_rotation_rejection(err: &WalletError) -> bool {
    match err {
        WalletError::Api { status, detail, .. } if *status == 400 || *status == 409 => {
            let lower = detail.to_ascii_lowercase();
            lower.contains("active_tree_id")
                || lower.contains("out_tree_id")
                || lower.contains("tree_id")
                || lower.contains("rotated")
        }
        _ => false,
    }
}

/// Build a shuffled `/v1/checkstate` batch padded with cryptographically random 32-byte decoy
/// nullifiers to at least `32` and a multiple of `32` per SIP-0002 §8.5.
///
/// Returns `(padded_and_shuffled_nullifiers, index_of_each_real_nullifier)`.
pub fn build_padded_checkstate_batch(real_nullifiers: &[Hash32]) -> (Vec<Hash32>, Vec<usize>) {
    let target_len = real_nullifiers
        .len()
        .max(CHECKSTATE_PADDING_MULTIPLE)
        .div_ceil(CHECKSTATE_PADDING_MULTIPLE)
        * CHECKSTATE_PADDING_MULTIPLE;
    let target_len = target_len.min(MAX_CHECKSTATE_BATCH);

    let mut tagged: Vec<(Option<usize>, Hash32)> = Vec::with_capacity(target_len);
    for (i, &nf) in real_nullifiers.iter().enumerate() {
        tagged.push((Some(i), nf));
    }
    while tagged.len() < target_len {
        let mut decoy = [0u8; 32];
        OsRng.fill_bytes(&mut decoy);
        tagged.push((None, decoy));
    }
    tagged.shuffle(&mut OsRng);

    let mut real_positions = vec![0usize; real_nullifiers.len()];
    let mut out = Vec::with_capacity(tagged.len());
    for (pos, (real_idx, nf)) in tagged.into_iter().enumerate() {
        if let Some(ri) = real_idx {
            real_positions[ri] = pos;
        }
        out.push(nf);
    }
    (out, real_positions)
}

/// Build a shuffled `/v1/restore` batch padded with cryptographically random 16-byte decoy
/// hint tags to a multiple of `64` (<= `MAX_RESTORE_BATCH = 256`) per SIP-0002 §8.5.
pub fn build_padded_restore_batch(real_tags: &[HintTag]) -> Vec<HintTag> {
    let target_len = real_tags
        .len()
        .max(RESTORE_PADDING_MULTIPLE)
        .div_ceil(RESTORE_PADDING_MULTIPLE)
        * RESTORE_PADDING_MULTIPLE;
    let target_len = target_len.min(MAX_RESTORE_BATCH);

    let mut out = Vec::with_capacity(target_len);
    out.extend_from_slice(real_tags);
    while out.len() < target_len {
        let mut decoy = [0u8; 16];
        OsRng.fill_bytes(&mut decoy);
        out.push(decoy);
    }
    out.shuffle(&mut OsRng);
    out
}

fn compute_completed_receive_key(
    fed_id: &Hash32,
    in_tree_id: u32,
    nullifiers: &[Hash32],
) -> String {
    let mut buf = Vec::with_capacity(4 + nullifiers.len() * 32);
    buf.extend_from_slice(&(nullifiers.len() as u32).to_le_bytes());
    for nf in nullifiers {
        buf.extend_from_slice(nf);
    }
    let digest = scruple_cash_core::blake3_domain(b"scruple-wallet-completed-rx-v1", &buf);
    format!(
        "{}:{}:{}",
        hex::encode(fed_id),
        in_tree_id,
        hex::encode(digest)
    )
}

fn random_request_id(prefix: &str) -> String {
    let mut rnd = [0u8; 12];
    OsRng.fill_bytes(&mut rnd);
    format!("{prefix}_{}", hex::encode(rnd))
}

async fn prove_blocking(
    pub_inputs: SwapMeltPublicInputs,
    witness: SwapMeltWitness,
) -> WalletResult<scruple_cash_zk::StarkProofBytes> {
    tokio::task::spawn_blocking(move || prove_swap_melt(&pub_inputs, &witness))
        .await
        .map_err(|e| WalletError::Storage(format!("STARK prover worker join error: {e}")))?
        .map_err(WalletError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_batch_padding_meets_sip0002_rules() {
        let nf1 = [[0x11u8; 32]];
        let (batch, pos) = build_padded_checkstate_batch(&nf1);
        assert_eq!(batch.len(), 32);
        assert_eq!(batch[pos[0]], nf1[0]);

        let nfs: Vec<Hash32> = (0u8..33).map(|i| [i; 32]).collect();
        let (batch2, pos2) = build_padded_checkstate_batch(&nfs);
        assert_eq!(batch2.len(), 64);
        for (i, &p) in pos2.iter().enumerate() {
            assert_eq!(batch2[p], nfs[i]);
        }

        let tags: Vec<HintTag> = (0u8..10).map(|i| [i; 16]).collect();
        let rbatch = build_padded_restore_batch(&tags);
        assert_eq!(rbatch.len(), 64);
        for t in &tags {
            assert!(rbatch.contains(t));
        }

        let tags2: Vec<HintTag> = (0u8..70).map(|i| [i; 16]).collect();
        let rbatch2 = build_padded_restore_batch(&tags2);
        assert_eq!(rbatch2.len(), 128);
    }
}
