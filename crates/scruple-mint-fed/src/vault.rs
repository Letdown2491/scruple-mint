//! Hot/Cold Tiered `xsl2:` Vault Custody (`scruple-ms-hd-v1`), batched payout transaction assembler,
//! Ownership-Proven FSS-RBF `bump_tx` builder, anti-zombie self-spend sweep builder, air-gapped
//! Cold -> Hot refill `xslms1:p:` QR / JSON exporter, and `IsolatedHotSigner` policy enforcer &
//! circuit breaker per SIP-0002 v1.1 §5.2 & §8.2.

use std::collections::{BTreeMap, BTreeSet};

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use scruple_cash_core::serde_hex::{hex83, hex83_vec, hex_bytes};
use scruple_cash_core::{
    check_signature_hints_fast, derive_multisig_keypair, derive_multisig_pubkey,
    format_address_bech32m, multisig_address_hash, sign_message, validate_bft_quorum_numbers,
    validate_public_key_curve, verify_signature, GuardianDescriptor, Hash32, Network,
    ADDR_VERSION_MULTISIG_SQISIGN_L1, DUST_FLOOR, MAX_MULTISIG_KEYS, MAX_STANDARD_TX_OUTPUTS,
    PK_LEN, SIG_LEN,
};

use crate::bft::{GuardianBftKeypair, GuardianQuorum};
use crate::error::{FedError, FedResult};
use crate::l1_tx::{
    build_multisig_rbf_bump, MultisigDescriptor, OutPoint, Output, PartialInput, PartialTx,
    Transaction, TxAuth, TxBump, Utxo,
};

/// Account index for Tier 1: Air-gapped Offline Cold Reserve `xsl2:` Vault (`scruple-ms-hd-v1`).
pub const COLD_VAULT_ACCOUNT: u32 = 0;

/// Account index for Tier 2: Online Rate-Limited Hot Payout Pool `xsl2:` Vault (`scruple-ms-hd-v1`).
pub const HOT_POOL_ACCOUNT: u32 = 1;

/// Maximum melt payout outputs per L1 batch transaction (63 payouts + 1 Hot Pool change = 64).
pub const MAX_MELTS_PER_BATCH: usize = MAX_STANDARD_TX_OUTPUTS - 1;

/// Recommended default Cold Reserve HD pubkey batch size for distributed guardian ceremonies.
pub const DEFAULT_COLD_HD_COUNT: u32 = 256;

/// Recommended default Hot Payout Pool HD pubkey batch size for distributed guardian ceremonies.
pub const DEFAULT_HOT_HD_COUNT: u32 = 2048;

/// Vault custody tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultTier {
    ColdReserve,
    HotPayoutPool,
}

/// Derived deterministic `xsl2:` vault address slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedVaultAddress {
    pub tier: VaultTier,
    pub index: u32,
    pub addr_hash: Hash32,
    pub address: String,
    pub descriptor: MultisigDescriptor,
}

/// Tracked L1 UTXO belonging to either the Cold Reserve Vault or Hot Payout Pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultUtxoRecord {
    pub tier: VaultTier,
    pub derivation_index: u32,
    pub outpoint: OutPoint,
    pub utxo: Utxo,
    pub mature: bool,
    /// If currently reserved by an in-flight melt batch or anti-zombie sweep, its batch ID.
    pub reserved_by_batch: Option<String>,
}

/// Solvency accounting inputs verified by `IsolatedHotSigner` before signing any Hot Pool payout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConservationInputs {
    pub confirmed_cold_utxos_grains: u64,
    pub confirmed_hot_utxos_grains: u64,
    pub total_minted_grains: u64,
    pub total_confirmed_melted_grains: u64,
    pub total_swap_fees_grains: u64,
    /// Liabilities (`payout + fee_reserve + fee`) of active unfinalized melt batches whose L1 tx
    /// is verified `confirmed` (`>= 1` conf) on local L1 RPC, whose spent inputs are already absent
    /// from the confirmed UTXO set, and whose melts' nullifiers are locked in `PENDING_NULLIFIERS_TABLE` (H2).
    #[serde(default)]
    pub inflight_mined_melt_liabilities_grains: u64,
}

impl ConservationInputs {
    pub fn total_confirmed_vault_grains(&self) -> u128 {
        u128::from(self.confirmed_cold_utxos_grains) + u128::from(self.confirmed_hot_utxos_grains)
    }

    /// Outstanding eCash liabilities:
    /// `max(0, minted - confirmed_melted - swap_fees - inflight_mined_melt_liabilities)`.
    pub fn outstanding_liabilities_grains(&self) -> u128 {
        u128::from(self.total_minted_grains)
            .saturating_sub(u128::from(self.total_confirmed_melted_grains))
            .saturating_sub(u128::from(self.total_swap_fees_grains))
            .saturating_sub(u128::from(self.inflight_mined_melt_liabilities_grains))
    }

    /// Returns `true` iff `sum(Confirmed L1 Vault UTXOs) >= Minted - ConfirmedMelted - SwapFees`.
    pub fn is_solvent(&self) -> bool {
        self.total_confirmed_vault_grains() >= self.outstanding_liabilities_grains()
    }

    /// Deficit in grains (`0` when solvent).
    pub fn deficit_grains(&self) -> u128 {
        self.outstanding_liabilities_grains()
            .saturating_sub(self.total_confirmed_vault_grains())
    }
}

/// A single BFT-committed, STARK-verified melt payout authorized for Hot Pool signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedMeltPayout {
    pub quote_id: String,
    pub recipient_addr_version: u8,
    pub recipient_addr_hash: Hash32,
    pub payout_amount_grains: u64,
    pub fee_reserve_grains: u64,
    pub bind_digest: Hash32,
    pub nullifiers_locked: bool,
}

/// Outflow rate-limit & conservation policy enforced by `IsolatedHotSigner`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotSignerPolicy {
    pub hot_pool_cap_grains: u64,
    pub hot_refill_threshold_grains: u64,
    pub hot_hourly_rate_limit_grains: u64,
    pub hot_daily_rate_limit_grains: u64,
    pub fee_rate_grains_per_byte: u64,
    pub min_tx_fee_grains: u64,
    pub max_rbf_fee_grains: u64,
}

impl Default for HotSignerPolicy {
    fn default() -> Self {
        Self {
            hot_pool_cap_grains: 50_000_000_000,         // 500 XSL
            hot_refill_threshold_grains: 10_000_000_000, // 100 XSL
            hot_hourly_rate_limit_grains: 5_000_000_000, // 50 XSL/hr
            hot_daily_rate_limit_grains: 25_000_000_000, // 250 XSL/day
            fee_rate_grains_per_byte: 2,
            min_tx_fee_grains: 500,
            max_rbf_fee_grains: 500_000,
        }
    }
}

/// Deterministic `scruple-ms-hd-v1` Cold Reserve & Hot Payout Pool address/key manager.
///
/// Cold Reserve private keys never touch online hosts: `cold_pubkey_pool` holds pre-derived
/// `(guardian_index -> pubkey)` batches per derivation index, while `hot_master_seeds` holds
/// online hot guardian seeds (or pre-derived hot keys) for automated rate-limited signing.
#[derive(Clone)]
pub struct VaultKeyManager {
    pub network: Network,
    pub threshold: u8,
    pub guardians_total: u8,
    /// Pre-derived Cold Reserve pubkeys per index: `index -> Vec<[u8; PK_LEN]>` (one per guardian).
    cold_pubkey_batches: BTreeMap<u32, Vec<[u8; PK_LEN]>>,
    /// Online Hot Payout Pool guardian master seeds (`64 B` BIP-39 seeds; zeroized on drop).
    /// Populated with all `N` seeds ONLY in legacy single-host mode; empty in distributed single-key mode.
    hot_master_seeds: Vec<Zeroizing<[u8; 64]>>,
    /// In v0.2 distributed single-key mode: ONLY this guardian's `(guardian_id, hot_master_seed)`.
    /// Zero other guardians' hot seeds and zero cold seeds ever exist in memory!
    local_hot_signer: Option<(u8, Zeroizing<[u8; 64]>)>,
    /// Pre-derived Hot Payout Pool pubkeys per index (for guardians whose hot seeds are remote).
    hot_pubkey_batches: BTreeMap<u32, Vec<[u8; PK_LEN]>>,
    /// Reverse lookup `addr_hash -> DerivedVaultAddress`.
    by_addr_hash: BTreeMap<Hash32, DerivedVaultAddress>,
}

/// Partial SQIsign signatures contributed by a single guardian (`(guardian_id, Vec<(signer_idx, sig_176)>)`).
pub type GuardianPartialSigs = (u8, Vec<(u8, [u8; SIG_LEN])>);

impl std::fmt::Debug for VaultKeyManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultKeyManager")
            .field("network", &self.network)
            .field("threshold", &self.threshold)
            .field("guardians_total", &self.guardians_total)
            .field("tracked_addresses", &self.by_addr_hash.len())
            .finish()
    }
}

impl VaultKeyManager {
    /// Construct a `VaultKeyManager` from pre-derived Cold Reserve pubkeys (air-gapped offline)
    /// and online Hot Pool guardian master seeds.
    ///
    /// Note: `cold_master_seeds` are accepted ONLY in `from_seeds_for_setup` (which pre-derives
    /// `initial_cold_pool_size` Cold pubkeys and immediately drops/zeroizes the cold seeds).
    pub fn from_cold_pubkeys_and_hot_seeds(
        network: Network,
        threshold: u8,
        guardians_total: u8,
        cold_pubkey_batches: BTreeMap<u32, Vec<[u8; PK_LEN]>>,
        hot_master_seeds: Vec<[u8; 64]>,
    ) -> FedResult<Self> {
        validate_bft_quorum_numbers(threshold, guardians_total)?;
        if hot_master_seeds.len() != guardians_total as usize {
            return Err(FedError::InvalidRequest(format!(
                "expected {guardians_total} hot guardian seeds, got {}",
                hot_master_seeds.len()
            )));
        }
        let mut mgr = Self {
            network,
            threshold,
            guardians_total,
            cold_pubkey_batches,
            hot_master_seeds: hot_master_seeds.into_iter().map(Zeroizing::new).collect(),
            local_hot_signer: None,
            hot_pubkey_batches: BTreeMap::new(),
            by_addr_hash: BTreeMap::new(),
        };
        // Eagerly register index 0 for both Cold and Hot vaults so `/v1/info` has canonical vault addrs.
        if mgr.cold_pubkey_batches.contains_key(&0) {
            let _ = mgr.derive_address(VaultTier::ColdReserve, 0)?;
        }
        let _ = mgr.derive_address(VaultTier::HotPayoutPool, 0)?;
        Ok(mgr)
    }

    /// Construct a v0.2 distributed single-key `VaultKeyManager` holding **ONLY** this guardian's
    /// 1 Hot SQIsign master seed (`0` other hot seeds, `0` cold seeds) plus pre-derived Cold &
    /// Hot pubkey batches exchanged during guardian ceremony setup.
    pub fn from_single_guardian_hot_seed(
        network: Network,
        threshold: u8,
        guardians_total: u8,
        cold_pubkey_batches: BTreeMap<u32, Vec<[u8; PK_LEN]>>,
        hot_pubkey_batches: BTreeMap<u32, Vec<[u8; PK_LEN]>>,
        local_guardian_id: u8,
        local_hot_seed: [u8; 64],
    ) -> FedResult<Self> {
        validate_bft_quorum_numbers(threshold, guardians_total)?;
        let hot0 = hot_pubkey_batches.get(&0).ok_or_else(|| {
            FedError::InvalidRequest("hot_pubkey_batches must contain at least index 0".into())
        })?;
        if hot0.len() != guardians_total as usize {
            return Err(FedError::InvalidRequest(format!(
                "hot_pubkey_batches[0] has {} keys, expected {guardians_total}",
                hot0.len()
            )));
        }
        let local_hot_pk0 = derive_multisig_pubkey(&local_hot_seed, HOT_POOL_ACCOUNT, 0);
        if !hot0.contains(&local_hot_pk0) {
            return Err(FedError::InvalidRequest(format!(
                "local hot seed pubkey for guardian {local_guardian_id} not present in hot_pubkey_batches[0]"
            )));
        }

        let cold_indices: Vec<u32> = cold_pubkey_batches.keys().copied().collect();
        let hot_indices: Vec<u32> = hot_pubkey_batches.keys().copied().collect();

        let mut mgr = Self {
            network,
            threshold,
            guardians_total,
            cold_pubkey_batches,
            hot_master_seeds: Vec::new(),
            local_hot_signer: Some((local_guardian_id, Zeroizing::new(local_hot_seed))),
            hot_pubkey_batches,
            by_addr_hash: BTreeMap::new(),
        };
        // Eagerly register index 0 (and cache descriptors for all pre-derived indices).
        for idx in cold_indices {
            let _ = mgr.derive_address(VaultTier::ColdReserve, idx)?;
        }
        for idx in hot_indices {
            let _ = mgr.derive_address(VaultTier::HotPayoutPool, idx)?;
        }
        Ok(mgr)
    }

    /// Construct a read-only `VaultKeyManager` using ONLY pre-derived public key batches
    /// (zero private keys loaded). Used by read-only operator utilities such as distributed
    /// `export-refill` so they can derive Cold/Hot vault addresses without opening `redb`
    /// or touching any private key material.
    pub fn from_public_batches_only(
        network: Network,
        threshold: u8,
        guardians_total: u8,
        cold_pubkey_batches: BTreeMap<u32, Vec<[u8; PK_LEN]>>,
        hot_pubkey_batches: BTreeMap<u32, Vec<[u8; PK_LEN]>>,
    ) -> FedResult<Self> {
        if threshold == 0 || threshold > guardians_total || guardians_total == 0 {
            return Err(FedError::InvalidRequest(
                "invalid multisig threshold".into(),
            ));
        }
        if !cold_pubkey_batches.contains_key(&0) || !hot_pubkey_batches.contains_key(&0) {
            return Err(FedError::InvalidRequest(
                "read-only VaultKeyManager requires index 0 in both cold_pubkey_batches and hot_pubkey_batches".into(),
            ));
        }
        let cold_indices: Vec<u32> = cold_pubkey_batches.keys().copied().collect();
        let hot_indices: Vec<u32> = hot_pubkey_batches.keys().copied().collect();
        let mut mgr = Self {
            network,
            threshold,
            guardians_total,
            cold_pubkey_batches,
            hot_master_seeds: Vec::new(),
            local_hot_signer: None,
            hot_pubkey_batches,
            by_addr_hash: BTreeMap::new(),
        };
        for idx in cold_indices {
            let _ = mgr.derive_address(VaultTier::ColdReserve, idx)?;
        }
        for idx in hot_indices {
            let _ = mgr.derive_address(VaultTier::HotPayoutPool, idx)?;
        }
        Ok(mgr)
    }

    pub fn is_single_guardian_mode(&self) -> bool {
        self.local_hot_signer.is_some()
    }

    pub fn local_guardian_id(&self) -> Option<u8> {
        self.local_hot_signer.as_ref().map(|(id, _)| *id)
    }

    /// Curve-validate EVERY pre-derived Cold Reserve and Hot Payout Pool SQIsign public key across
    /// all indices `0..len` (not just index 0!) and verify each batch has `guardians_total`
    /// distinct valid keys.
    pub fn validate_all_pubkey_batches(&self) -> FedResult<()> {
        for (tier_name, batches) in [
            ("cold", &self.cold_pubkey_batches),
            ("hot", &self.hot_pubkey_batches),
        ] {
            for (&idx, pks) in batches {
                if pks.len() != self.guardians_total as usize {
                    return Err(FedError::InvalidRequest(format!(
                        "{tier_name} pubkey batch index {idx} has {} keys, expected {}",
                        pks.len(),
                        self.guardians_total
                    )));
                }
                for (pos, pk) in pks.iter().enumerate() {
                    if *pk == [0u8; PK_LEN] || validate_public_key_curve(pk).is_err() {
                        return Err(FedError::InvalidRequest(format!(
                            "invalid supersingular SQIsign curve for {tier_name} pubkey at index {idx}, guardian pos {pos}"
                        )));
                    }
                }
                let _ = MultisigDescriptor::new(self.threshold, pks.clone())?;
            }
        }
        Ok(())
    }

    /// Produce ONLY this guardian's 176-byte SQIsign partial signature(s) for a canonical unsigned
    /// Hot Pool `Transaction`, returning one `(signer_idx_in_sorted_pubkeys, sig_176)` entry per
    /// unique spent `(addr_version, addr_hash)` in canonical `tx.auth` ascending order.
    pub fn sign_partial_hot_tx(
        &self,
        tx: &Transaction,
        spent_utxos: &[Utxo],
        utxo_key_indices: &[u32],
    ) -> FedResult<Vec<(u8, [u8; SIG_LEN])>> {
        let (_, local_seed) = self.local_hot_signer.as_ref().ok_or_else(|| {
            FedError::Quorum("sign_partial_hot_tx requires single-guardian hot signer mode".into())
        })?;
        if spent_utxos.len() != tx.inputs.len() || utxo_key_indices.len() != spent_utxos.len() {
            return Err(FedError::InvalidRequest(
                "spent_utxos and utxo_key_indices must match tx.inputs length".into(),
            ));
        }
        let sh = tx.sighash(spent_utxos)?;

        // Map each unique spent `(addr_version, addr_hash)` in canonical ascending order to its derivation index.
        let mut addr_to_index: BTreeMap<(u8, Hash32), u32> = BTreeMap::new();
        for (utxo, &key_idx) in spent_utxos.iter().zip(utxo_key_indices.iter()) {
            if utxo.output.addr_version != ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                return Err(FedError::InvalidRequest(
                    "Hot Pool tx inputs must be v2 xsl2: multisig UTXOs".into(),
                ));
            }
            addr_to_index.insert((utxo.output.addr_version, utxo.output.addr_hash), key_idx);
        }

        let mut out = Vec::with_capacity(addr_to_index.len());
        for ((_, addr_hash), key_idx) in addr_to_index {
            let derived = self.lookup_by_hash(&addr_hash).ok_or_else(|| {
                FedError::InvalidRequest(format!(
                    "missing Hot Pool descriptor for addr_hash {}",
                    hex::encode(addr_hash)
                ))
            })?;
            if derived.tier != VaultTier::HotPayoutPool || derived.index != key_idx {
                return Err(FedError::PolicyViolation(
                    "attempted partial hot sign on non-Hot-Pool or mismatched derivation index"
                        .into(),
                ));
            }
            let (local_pk, local_sk) =
                derive_multisig_keypair(local_seed, HOT_POOL_ACCOUNT, key_idx);
            let signer_idx = derived
                .descriptor
                .pubkeys
                .iter()
                .position(|pk| pk == &local_pk)
                .ok_or_else(|| {
                    FedError::Quorum(format!(
                        "local hot pubkey at index {key_idx} not in multisig descriptor"
                    ))
                })? as u8;
            let sig = sign_message(&local_sk, &sh)?;
            out.push((signer_idx, sig));
        }
        Ok(out)
    }

    fn extract_required_v2_addrs(
        unsigned_tx: &Transaction,
        spent_utxos: &[Utxo],
        caller: &str,
    ) -> FedResult<Vec<(u8, Hash32)>> {
        if spent_utxos.len() != unsigned_tx.inputs.len() {
            return Err(FedError::InvalidRequest(
                "spent_utxos length != unsigned_tx.inputs length".into(),
            ));
        }
        let mut required_addrs: BTreeSet<(u8, Hash32)> = BTreeSet::new();
        for u in spent_utxos {
            if u.output.addr_version != ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                return Err(FedError::InvalidRequest(format!(
                    "{caller} expects v2 xsl2: multisig UTXOs"
                )));
            }
            required_addrs.insert((u.output.addr_version, u.output.addr_hash));
        }
        Ok(required_addrs.into_iter().collect())
    }

    /// Verify a single guardian's inner SQIsign partial signature(s) against the canonical
    /// `sighash` and expected Hot Pool pubkey(s) (H4: called BEFORE inserting into the partial-sig
    /// quorum set / calling `set.abort_all()` so a fast Byzantine peer returning empty or invalid
    /// SQIsign bytes can NEVER win the race and abort honest peers!).
    pub fn verify_partial_hot_sigs(
        &self,
        unsigned_tx: &Transaction,
        spent_utxos: &[Utxo],
        partial_sigs: &[(u8, [u8; SIG_LEN])],
        expected_guardian_pos: Option<usize>,
    ) -> FedResult<()> {
        let required_list =
            Self::extract_required_v2_addrs(unsigned_tx, spent_utxos, "verify_partial_hot_sigs")?;
        let sh = unsigned_tx.sighash(spent_utxos)?;
        if partial_sigs.len() != required_list.len() {
            return Err(FedError::Quorum(format!(
                "partial SQIsign count {} != required unique spent addresses {}",
                partial_sigs.len(),
                required_list.len()
            )));
        }

        for (pos, &(_, addr_hash)) in required_list.iter().enumerate() {
            let derived = self.lookup_by_hash(&addr_hash).ok_or_else(|| {
                FedError::InvalidRequest(format!(
                    "missing Hot Pool descriptor for addr_hash {}",
                    hex::encode(addr_hash)
                ))
            })?;
            if derived.tier != VaultTier::HotPayoutPool {
                return Err(FedError::PolicyViolation(
                    "partial SQIsign verification attempted on non-Hot-Pool address".into(),
                ));
            }
            let (signer_idx, sig) = partial_sigs[pos];
            let pk = derived
                .descriptor
                .pubkeys
                .get(signer_idx as usize)
                .ok_or_else(|| {
                    FedError::Quorum(format!("invalid SQIsign signer_idx {signer_idx}"))
                })?;
            if let (Some(gpos), Some(batch_pks)) = (
                expected_guardian_pos,
                self.hot_pubkey_batches.get(&derived.index),
            ) {
                let expected_pk = batch_pks.get(gpos).ok_or_else(|| {
                    FedError::Quorum(format!(
                        "guardian position {gpos} out of bounds for hot pubkey batch {}",
                        derived.index
                    ))
                })?;
                if pk != expected_pk {
                    return Err(FedError::Quorum(format!(
                        "partial SQIsign signer_idx {signer_idx} does not match guardian's expected Hot pubkey at index {}",
                        derived.index
                    )));
                }
            }
            check_signature_hints_fast(pk, &sig)?;
            verify_signature(pk, &sh, &sig)?;
        }
        Ok(())
    }

    /// Verify `>= M` valid SQIsign partial signatures from distinct guardians and assemble a
    /// canonical Scruple L1 `Transaction` with `TxAuth::Multisig` entries.
    ///
    /// `partial_sigs_by_guardian` maps `guardian_id -> Vec<(signer_idx, sig_176)>` aligned 1-to-1
    /// with the unique spent `(addr_version, addr_hash)` entries in canonical ascending order.
    pub fn assemble_hot_tx_with_partial_sigs(
        &self,
        unsigned_tx: &Transaction,
        spent_utxos: &[Utxo],
        partial_sigs_by_guardian: &[GuardianPartialSigs],
    ) -> FedResult<Transaction> {
        let required_list = Self::extract_required_v2_addrs(
            unsigned_tx,
            spent_utxos,
            "assemble_hot_tx_with_partial_sigs",
        )?;
        let sh = unsigned_tx.sighash(spent_utxos)?;
        let mut auth_entries = Vec::with_capacity(required_list.len());

        for (pos, &(_, addr_hash)) in required_list.iter().enumerate() {
            let derived = self.lookup_by_hash(&addr_hash).ok_or_else(|| {
                FedError::InvalidRequest(format!(
                    "missing Hot Pool descriptor for addr_hash {}",
                    hex::encode(addr_hash)
                ))
            })?;
            let desc = &derived.descriptor;
            let mut valid_by_signer: BTreeMap<u8, [u8; SIG_LEN]> = BTreeMap::new();
            for (_gid, sig_list) in partial_sigs_by_guardian {
                let Some(&(signer_idx, sig)) = sig_list.get(pos) else {
                    continue;
                };
                if valid_by_signer.contains_key(&signer_idx) {
                    continue;
                }
                let Some(pk) = desc.pubkeys.get(signer_idx as usize) else {
                    continue;
                };
                if check_signature_hints_fast(pk, &sig).is_ok()
                    && verify_signature(pk, &sh, &sig).is_ok()
                {
                    valid_by_signer.insert(signer_idx, sig);
                }
            }
            if valid_by_signer.len() < desc.threshold as usize {
                return Err(FedError::Quorum(format!(
                    "insufficient valid SQIsign partial signatures for {}: have {}, need {}",
                    hex::encode(addr_hash),
                    valid_by_signer.len(),
                    desc.threshold
                )));
            }
            let chosen: Vec<(u8, [u8; SIG_LEN])> = valid_by_signer
                .into_iter()
                .take(desc.threshold as usize)
                .collect();
            let entry = TxAuth::multisig(desc.threshold, desc.pubkeys.clone(), chosen);
            entry.validate_structure()?;
            auth_entries.push(entry);
        }

        let mut tx = unsigned_tx.clone();
        tx.auth = auth_entries;
        Ok(tx)
    }

    /// Convenience constructor for Devnet/Testnet/testing: pre-derives `cold_pool_size` Cold
    /// Reserve public keys from `cold_master_seeds` (via `scruple-ms-hd-v1` account 0), drops the
    /// cold seeds immediately (simulating air-gapped cold storage), and retains `hot_master_seeds`
    /// for online Hot Pool signing.
    pub fn from_seeds_for_setup(
        network: Network,
        threshold: u8,
        cold_master_seeds: &[[u8; 64]],
        hot_master_seeds: Vec<[u8; 64]>,
        cold_pool_size: u32,
    ) -> FedResult<Self> {
        let n = cold_master_seeds.len();
        if n == 0 || n > MAX_MULTISIG_KEYS {
            return Err(FedError::InvalidRequest(format!(
                "guardian count {n} out of range 1..={MAX_MULTISIG_KEYS}"
            )));
        }
        let mut cold_batches = BTreeMap::new();
        for idx in 0..cold_pool_size.max(1) {
            let mut pks = Vec::with_capacity(n);
            for seed in cold_master_seeds {
                pks.push(derive_multisig_pubkey(seed, COLD_VAULT_ACCOUNT, idx));
            }
            cold_batches.insert(idx, pks);
        }
        Self::from_cold_pubkeys_and_hot_seeds(
            network,
            threshold,
            n as u8,
            cold_batches,
            hot_master_seeds,
        )
    }

    /// Register an additional pre-derived Cold Reserve pubkey batch for `index` (exported from
    /// air-gapped guardians).
    pub fn register_cold_pubkey_batch(
        &mut self,
        index: u32,
        pubkeys: Vec<[u8; PK_LEN]>,
    ) -> FedResult<DerivedVaultAddress> {
        if pubkeys.len() != self.guardians_total as usize {
            return Err(FedError::InvalidRequest(format!(
                "expected {} cold pubkeys, got {}",
                self.guardians_total,
                pubkeys.len()
            )));
        }
        self.cold_pubkey_batches.insert(index, pubkeys);
        self.derive_address(VaultTier::ColdReserve, index)
    }

    /// Derive (and cache in reverse lookup table) the canonical `xsl2:` Bech32m address for
    /// `(tier, index)` using `scruple-ms-hd-v1`.
    pub fn derive_address(
        &mut self,
        tier: VaultTier,
        index: u32,
    ) -> FedResult<DerivedVaultAddress> {
        let raw_pks: Vec<[u8; PK_LEN]> = match tier {
            VaultTier::ColdReserve => {
                self.cold_pubkey_batches
                    .get(&index)
                    .cloned()
                    .ok_or_else(|| {
                        FedError::InvalidRequest(format!(
                            "cold reserve pubkey batch not pre-derived for index {index}"
                        ))
                    })?
            }
            VaultTier::HotPayoutPool => {
                if let Some(cached) = self.hot_pubkey_batches.get(&index) {
                    cached.clone()
                } else if !self.hot_master_seeds.is_empty() {
                    let mut pks = Vec::with_capacity(self.hot_master_seeds.len());
                    for seed in &self.hot_master_seeds {
                        pks.push(derive_multisig_pubkey(seed, HOT_POOL_ACCOUNT, index));
                    }
                    self.hot_pubkey_batches.insert(index, pks.clone());
                    pks
                } else {
                    return Err(FedError::InvalidRequest(format!(
                        "hot pool pubkey batch not pre-derived for index {index}"
                    )));
                }
            }
        };

        let descriptor = MultisigDescriptor::new(self.threshold, raw_pks)?;
        let addr_hash = multisig_address_hash(descriptor.threshold, &descriptor.pubkeys)?;
        let address =
            format_address_bech32m(self.network, ADDR_VERSION_MULTISIG_SQISIGN_L1, &addr_hash);
        let derived = DerivedVaultAddress {
            tier,
            index,
            addr_hash,
            address,
            descriptor,
        };
        self.by_addr_hash.insert(addr_hash, derived.clone());
        Ok(derived)
    }

    /// Lookup a previously derived vault address by its 32-byte `addr_hash`.
    pub fn lookup_by_hash(&self, addr_hash: &Hash32) -> Option<&DerivedVaultAddress> {
        self.by_addr_hash.get(addr_hash)
    }

    /// Return all tracked `addr_hash`es belonging to `tier` (or both tiers if `None`).
    pub fn tracked_addr_hashes(&self, tier: Option<VaultTier>) -> Vec<Hash32> {
        self.by_addr_hash
            .values()
            .filter(|d| tier.map(|t| d.tier == t).unwrap_or(true))
            .map(|d| d.addr_hash)
            .collect()
    }

    /// Return public Bech32m addresses for `tier`.
    pub fn tracked_addresses(&self, tier: VaultTier) -> Vec<String> {
        self.tracked_derived_addresses(tier)
            .into_iter()
            .map(|d| d.address)
            .collect()
    }

    /// Return all derived vault addresses for `tier`, sorted by derivation `index`.
    pub fn tracked_derived_addresses(&self, tier: VaultTier) -> Vec<DerivedVaultAddress> {
        let mut items: Vec<DerivedVaultAddress> = self
            .by_addr_hash
            .values()
            .filter(|d| d.tier == tier)
            .cloned()
            .collect();
        items.sort_by_key(|d| d.index);
        items
    }

    /// Derive Hot Pool SQIsign signing keypairs `(pk, sk)` for `index` (only for online Hot Pool!).
    pub fn hot_signing_keys_for_index(
        &self,
        index: u32,
    ) -> Vec<([u8; PK_LEN], Zeroizing<Vec<u8>>)> {
        self.hot_master_seeds
            .iter()
            .map(|seed| derive_multisig_keypair(seed, HOT_POOL_ACCOUNT, index))
            .collect()
    }

    /// Decide whether a new deposit quote routes directly to Cold Reserve Vault or Hot Payout Pool
    /// per SIP-0002 v1.1 §5.2 & H1:
    /// - Whenever `hot_pool_balance >= hot_pool_cap_grains` or `hot_pool_balance + amount > cap`,
    ///   new deposits MUST route directly to air-gapped Cold Reserve Vault.
    /// - If Cold Reserve pre-derived HD slots are exhausted at `next_cold_index`, returns
    ///   `Err(FedError::PolicyViolation)` (HTTP 503) rather than silently spilling Cold deposits
    ///   into the online Hot Payout Pool!
    /// - Otherwise, small deposits may route to Hot Payout Pool to replenish hot liquidity.
    pub fn select_deposit_tier(
        &self,
        hot_pool_balance_grains: u64,
        deposit_amount_grains: u64,
        policy: &HotSignerPolicy,
        next_cold_index: u32,
    ) -> FedResult<VaultTier> {
        let should_route_cold = hot_pool_balance_grains >= policy.hot_pool_cap_grains
            || hot_pool_balance_grains.saturating_add(deposit_amount_grains)
                > policy.hot_pool_cap_grains;
        if should_route_cold {
            if !self.cold_pubkey_batches.contains_key(&next_cold_index) {
                return Err(FedError::PolicyViolation(format!(
                    "cold reserve HD address pool exhausted at index {next_cold_index}; refusing to spill Cold deposit into Hot Payout Pool"
                )));
            }
            return Ok(VaultTier::ColdReserve);
        }
        Ok(VaultTier::HotPayoutPool)
    }
}

/// Isolated Hot Signer policy enforcer & automatic circuit breaker per SIP-0002 v1.1 §5.2 & §8.2.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsolatedHotSigner {
    pub policy: HotSignerPolicy,
    /// Rolling outflow log `(unix_timestamp, outflow_grains)` for 1h & 24h rate limiting.
    pub outflow_log: Vec<(u64, u64)>,
    /// When `Some(reason)`, all hot signing is halted immediately until operator intervention.
    pub circuit_breaker_reason: Option<String>,
}

impl IsolatedHotSigner {
    pub fn new(policy: HotSignerPolicy) -> Self {
        Self {
            policy,
            outflow_log: Vec::new(),
            circuit_breaker_reason: None,
        }
    }

    pub fn is_tripped(&self) -> bool {
        self.circuit_breaker_reason.is_some()
    }

    pub fn trip(&mut self, reason: impl Into<String>) -> FedError {
        let msg = reason.into();
        self.circuit_breaker_reason = Some(msg.clone());
        FedError::CircuitBreakerTripped(msg)
    }

    pub fn reset_circuit_breaker(&mut self) {
        self.circuit_breaker_reason = None;
    }

    fn prune_outflow_log(&mut self, now_unix: u64) {
        let cutoff = now_unix.saturating_sub(86_400);
        self.outflow_log.retain(|(ts, _)| *ts >= cutoff);
    }

    pub fn rolling_outflows(&self, now_unix: u64) -> (u64, u64) {
        let hour_cutoff = now_unix.saturating_sub(3_600);
        let day_cutoff = now_unix.saturating_sub(86_400);
        let mut hourly = 0u64;
        let mut daily = 0u64;
        for &(ts, amt) in &self.outflow_log {
            if ts >= day_cutoff {
                daily = daily.saturating_add(amt);
            }
            if ts >= hour_cutoff {
                hourly = hourly.saturating_add(amt);
            }
        }
        (hourly, daily)
    }

    /// Deterministic read-only policy checks for `ProposeMeltBatch` that depend ONLY on
    /// BFT-replicated state (circuit breaker, batch size, locked nullifiers, bind_digest, dust
    /// floor, and rolling hourly/daily outflow limits — NEVER live L1 UTXO balances).
    ///
    /// Safe and mandatory to enforce on BOTH live proposals and historical catch-up replay (`H-04`).
    pub fn check_melt_batch_deterministic_policy(
        &self,
        now_unix: u64,
        approved_melts: &[ApprovedMeltPayout],
        include_pending_payout: bool,
    ) -> FedResult<u64> {
        if let Some(reason) = &self.circuit_breaker_reason {
            return Err(FedError::CircuitBreakerTripped(reason.clone()));
        }
        if approved_melts.is_empty() {
            return Err(FedError::InvalidRequest("empty melt batch".into()));
        }
        if approved_melts.len() > MAX_MELTS_PER_BATCH {
            return Err(FedError::InvalidRequest(format!(
                "melt batch size {} exceeds MAX_MELTS_PER_BATCH ({MAX_MELTS_PER_BATCH})",
                approved_melts.len()
            )));
        }
        let mut total_payout = 0u64;
        for m in approved_melts {
            if !m.nullifiers_locked {
                return Err(FedError::PolicyViolation(format!(
                    "melt {} missing locked nullifiers in PENDING_NULLIFIERS_TABLE",
                    m.quote_id
                )));
            }
            if m.bind_digest == [0u8; 32] {
                return Err(FedError::PolicyViolation(format!(
                    "melt {} has zero bind_digest",
                    m.quote_id
                )));
            }
            if m.payout_amount_grains < DUST_FLOOR {
                return Err(FedError::PolicyViolation(format!(
                    "melt {} payout {} below DUST_FLOOR {DUST_FLOOR}",
                    m.quote_id, m.payout_amount_grains
                )));
            }
            total_payout = total_payout
                .checked_add(m.payout_amount_grains)
                .ok_or_else(|| FedError::PolicyViolation("melt batch payout overflow".into()))?;
        }
        let (hourly, daily) = self.rolling_outflows(now_unix);
        let add = if include_pending_payout {
            total_payout
        } else {
            0
        };
        if hourly.saturating_add(add) > self.policy.hot_hourly_rate_limit_grains {
            return Err(FedError::PolicyViolation(format!(
                "hot hourly outflow rate limit exceeded: {} + {} > {}",
                hourly, add, self.policy.hot_hourly_rate_limit_grains
            )));
        }
        if daily.saturating_add(add) > self.policy.hot_daily_rate_limit_grains {
            return Err(FedError::PolicyViolation(format!(
                "hot daily outflow rate limit exceeded: {} + {} > {}",
                daily, add, self.policy.hot_daily_rate_limit_grains
            )));
        }
        Ok(total_payout)
    }

    /// Read-only policy & conservation check for distributed BFT melt proposals (`ProposeMeltBatch`)
    /// and single-guardian partial signing (`sign_local_melt_batch`).
    ///
    /// When `include_pending_payout` is `true`, verifies `rolling + total_payout <= limit`.
    /// When `false` (already recorded at BFT commit), verifies `rolling <= limit`.
    pub fn check_melt_batch_policy(
        &self,
        now_unix: u64,
        conservation: ConservationInputs,
        approved_melts: &[ApprovedMeltPayout],
        include_pending_payout: bool,
    ) -> FedResult<u64> {
        if let Some(reason) = &self.circuit_breaker_reason {
            return Err(FedError::CircuitBreakerTripped(reason.clone()));
        }
        if approved_melts.is_empty() {
            return Err(FedError::InvalidRequest("empty melt batch".into()));
        }
        if approved_melts.len() > MAX_MELTS_PER_BATCH {
            return Err(FedError::InvalidRequest(format!(
                "melt batch size {} exceeds MAX_MELTS_PER_BATCH ({MAX_MELTS_PER_BATCH})",
                approved_melts.len()
            )));
        }
        if !conservation.is_solvent() {
            return Err(FedError::PolicyViolation(format!(
                "global conservation invariant violated: deficit {} grains (vault={} < liabilities={})",
                conservation.deficit_grains(),
                conservation.total_confirmed_vault_grains(),
                conservation.outstanding_liabilities_grains()
            )));
        }
        self.check_melt_batch_deterministic_policy(now_unix, approved_melts, include_pending_payout)
    }

    /// Deterministically prune and record a BFT-committed melt batch outflow in the rolling window.
    pub fn record_approved_outflow(&mut self, now_unix: u64, total_payout: u64) {
        self.prune_outflow_log(now_unix);
        self.outflow_log.push((now_unix, total_payout));
    }

    /// Independently validate all policy invariants, conservation invariant, and rate limits,
    /// then co-sign a batched Hot Pool melt `Transaction` with `>= M` Hot SQIsign keys.
    pub fn authorize_and_sign_melt_batch(
        &mut self,
        now_unix: u64,
        conservation: ConservationInputs,
        approved_melts: &[ApprovedMeltPayout],
        hot_inputs: &[VaultUtxoRecord],
        change_address: &DerivedVaultAddress,
        vault_keys: &VaultKeyManager,
    ) -> FedResult<SignedMeltBatch> {
        self.prune_outflow_log(now_unix);
        let total_payout =
            match self.check_melt_batch_policy(now_unix, conservation, approved_melts, true) {
                Ok(total) => total,
                Err(FedError::PolicyViolation(reason)) => return Err(self.trip(reason)),
                Err(other) => return Err(other),
            };
        let mut total_fee_reserve = 0u64;
        for m in approved_melts {
            total_fee_reserve = total_fee_reserve
                .checked_add(m.fee_reserve_grains)
                .ok_or_else(|| self.trip("melt batch fee_reserve overflow"))?;
        }

        // Verify every input belongs strictly to Tier 2 Hot Payout Pool (never Cold Reserve!).
        for u in hot_inputs {
            if u.tier != VaultTier::HotPayoutPool {
                return Err(
                    self.trip("attempted to spend non-Hot-Pool UTXO in automated hot melt signer")
                );
            }
        }
        if change_address.tier != VaultTier::HotPayoutPool || change_address.index != 0 {
            return Err(
                self.trip("melt batch change address must be reserved Hot Payout Pool index 0")
            );
        }

        // 5. Assemble deterministic canonical outputs (<= 63 melt payouts + optional 1 Hot change).
        let estimated_fee = estimate_multisig_tx_fee(
            hot_inputs.len(),
            approved_melts.len() + 1,
            vault_keys.threshold,
            vault_keys.guardians_total,
            &self.policy,
        );
        let fee_to_pay = estimated_fee.min(total_fee_reserve.max(self.policy.min_tx_fee_grains));

        let total_in: u64 = hot_inputs
            .iter()
            .try_fold(0u64, |acc, u| acc.checked_add(u.utxo.output.amount))
            .ok_or_else(|| FedError::InvalidRequest("input sum overflow".into()))?;
        let required = total_payout
            .checked_add(fee_to_pay)
            .ok_or_else(|| FedError::InvalidRequest("required amount overflow".into()))?;
        if total_in < required {
            return Err(FedError::InsufficientHotLiquidity {
                required,
                available: total_in,
            });
        }

        let mut outputs: Vec<Output> = approved_melts
            .iter()
            .map(|m| {
                Output::new(
                    m.recipient_addr_version,
                    m.recipient_addr_hash,
                    m.payout_amount_grains,
                )
            })
            .collect();
        let raw_change = total_in - required;
        let change_amount = if raw_change >= DUST_FLOOR {
            outputs.push(Output::new_v2(change_address.addr_hash, raw_change));
            raw_change
        } else {
            0
        };
        let actual_fee = total_in - total_payout - change_amount;

        let (tx, spent_inputs, descriptors) = propose_and_sign_hot_tx(
            hot_inputs,
            outputs,
            vault_keys,
            "missing vault descriptor for hot input",
        )?;
        let txid = tx.txid();

        // Record approved outflow in rolling rate-limit window.
        self.outflow_log.push((now_unix, total_payout));

        Ok(SignedMeltBatch {
            tx,
            txid,
            spent_inputs,
            input_descriptors: descriptors,
            change_descriptor: change_address.descriptor.clone(),
            change_derivation_index: change_address.index,
            change_amount_grains: change_amount,
            fee_grains: actual_fee,
            total_payout_grains: total_payout,
        })
    }

    /// Build and sign an Ownership-Proven FSS-RBF `TxBump` for a stalled in-flight melt batch,
    /// shrinking ONLY the Hot Pool change output by `additional_fee_grains`.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_and_sign_rbf_bump(
        &mut self,
        old_tx: &Transaction,
        spent_inputs: &[PartialInput],
        input_descriptors: &[MultisigDescriptor],
        input_derivation_indices: &[u32],
        change_descriptor: &MultisigDescriptor,
        change_derivation_index: u32,
        cumulative_fee_after_bump: u64,
        additional_fee_grains: u64,
        vault_keys: &VaultKeyManager,
    ) -> FedResult<TxBump> {
        if let Some(reason) = &self.circuit_breaker_reason {
            return Err(FedError::CircuitBreakerTripped(reason.clone()));
        }
        if cumulative_fee_after_bump > self.policy.max_rbf_fee_grains {
            return Err(FedError::PolicyViolation(format!(
                "RBF cumulative fee {cumulative_fee_after_bump} exceeds max_rbf_fee_grains {}",
                self.policy.max_rbf_fee_grains
            )));
        }

        // Gather all needed Hot Pool child signing keys (inputs + change descriptor), keeping
        // every secret key inside `Zeroizing<Vec<u8>>` until dropped.
        let mut all_indices: BTreeSet<u32> = input_derivation_indices.iter().copied().collect();
        all_indices.insert(change_derivation_index);
        let owned_keys: Vec<([u8; PK_LEN], Zeroizing<Vec<u8>>)> = all_indices
            .into_iter()
            .flat_map(|idx| vault_keys.hot_signing_keys_for_index(idx))
            .collect();
        let cosigner_refs: Vec<([u8; PK_LEN], &[u8])> = owned_keys
            .iter()
            .map(|(pk, sk)| (*pk, sk.as_slice()))
            .collect();
        build_multisig_rbf_bump(
            old_tx,
            spent_inputs,
            input_descriptors,
            change_descriptor,
            additional_fee_grains,
            &cosigner_refs,
        )
    }

    /// Build and sign a mandatory anti-zombie Hot Pool self-spend consuming at least one input
    /// of an abandoned melt transaction (plus optional additional Hot Pool inputs if the first
    /// abandoned input alone is smaller than `fee + DUST_FLOOR`) and sweeping 100% (minus fee)
    /// back to `sweep_dest` (another federation Hot Pool `xsl2:` address) before any melt can
    /// transition to `REFUNDED`.
    pub fn authorize_and_sign_anti_zombie_sweep(
        &mut self,
        abandoned_input: &VaultUtxoRecord,
        sweep_dest: &DerivedVaultAddress,
        vault_keys: &VaultKeyManager,
    ) -> FedResult<Transaction> {
        self.authorize_and_sign_anti_zombie_sweep_multi(
            std::slice::from_ref(abandoned_input),
            sweep_dest,
            vault_keys,
        )
    }

    /// Multi-input variant of [`Self::authorize_and_sign_anti_zombie_sweep`] allowing additional
    /// available Hot Pool UTXOs to be included when the abandoned input alone cannot cover
    /// `sweep_fee + DUST_FLOOR`.
    pub fn authorize_and_sign_anti_zombie_sweep_multi(
        &mut self,
        sweep_inputs: &[VaultUtxoRecord],
        sweep_dest: &DerivedVaultAddress,
        vault_keys: &VaultKeyManager,
    ) -> FedResult<Transaction> {
        if let Some(reason) = &self.circuit_breaker_reason {
            return Err(FedError::CircuitBreakerTripped(reason.clone()));
        }
        if sweep_inputs.is_empty() {
            return Err(FedError::InvalidRequest(
                "anti-zombie sweep requires at least one input".into(),
            ));
        }
        if sweep_dest.tier != VaultTier::HotPayoutPool
            || sweep_dest.index != 0
            || sweep_inputs
                .iter()
                .any(|u| u.tier != VaultTier::HotPayoutPool)
        {
            return Err(self.trip(
                "anti-zombie sweep must operate strictly within Hot Payout Pool and return to reserved index 0",
            ));
        }

        let fee = estimate_multisig_tx_fee(
            sweep_inputs.len(),
            1,
            vault_keys.threshold,
            vault_keys.guardians_total,
            &self.policy,
        )
        .max(self.policy.min_tx_fee_grains);

        let total_in: u64 = sweep_inputs
            .iter()
            .try_fold(0u64, |acc, u| acc.checked_add(u.utxo.output.amount))
            .ok_or_else(|| FedError::InvalidRequest("anti-zombie input sum overflow".into()))?;
        if total_in < fee.saturating_add(DUST_FLOOR) {
            return Err(FedError::PolicyViolation(format!(
                "anti-zombie sweep inputs ({total_in} grains) too small to cover fee ({fee}) + DUST_FLOOR"
            )));
        }

        let sweep_out = Output::new_v2(sweep_dest.addr_hash, total_in - fee);
        let (tx, _, _) = propose_and_sign_hot_tx(
            sweep_inputs,
            vec![sweep_out],
            vault_keys,
            "missing descriptor for anti-zombie hot input",
        )?;
        Ok(tx)
    }

    /// Build and sign a Hot -> Cold surplus sweep transaction whenever Hot Pool balance exceeds
    /// `hot_pool_cap_grains`.
    pub fn build_hot_surplus_sweep(
        &self,
        hot_inputs: &[VaultUtxoRecord],
        cold_dest: &DerivedVaultAddress,
        hot_change_dest: &DerivedVaultAddress,
        sweep_amount_grains: u64,
        vault_keys: &VaultKeyManager,
    ) -> FedResult<Transaction> {
        if cold_dest.tier != VaultTier::ColdReserve
            || hot_change_dest.tier != VaultTier::HotPayoutPool
        {
            return Err(FedError::InvalidRequest(
                "hot surplus sweep requires ColdReserve destination and HotPayoutPool change"
                    .into(),
            ));
        }
        if sweep_amount_grains < DUST_FLOOR {
            return Err(FedError::InvalidRequest(
                "surplus sweep amount below DUST_FLOOR".into(),
            ));
        }
        let fee = estimate_multisig_tx_fee(
            hot_inputs.len(),
            2,
            vault_keys.threshold,
            vault_keys.guardians_total,
            &self.policy,
        );
        let total_in: u64 = hot_inputs
            .iter()
            .try_fold(0u64, |acc, u| acc.checked_add(u.utxo.output.amount))
            .ok_or_else(|| {
                FedError::InvalidRequest("hot surplus sweep input sum overflow".into())
            })?;
        if total_in < sweep_amount_grains.saturating_add(fee) {
            return Err(FedError::InsufficientHotLiquidity {
                required: sweep_amount_grains.saturating_add(fee),
                available: total_in,
            });
        }
        let mut outputs = vec![Output::new_v2(cold_dest.addr_hash, sweep_amount_grains)];
        let change = total_in - sweep_amount_grains - fee;
        if change >= DUST_FLOOR {
            outputs.push(Output::new_v2(hot_change_dest.addr_hash, change));
        }
        let (tx, _, _) =
            propose_and_sign_hot_tx(hot_inputs, outputs, vault_keys, "missing hot descriptor")?;
        Ok(tx)
    }
}

fn collect_vault_inputs_and_descriptors<'a>(
    records: impl IntoIterator<Item = &'a VaultUtxoRecord>,
    vault_keys: &VaultKeyManager,
    missing_msg: &str,
) -> FedResult<(Vec<PartialInput>, Vec<MultisigDescriptor>, BTreeSet<u32>)> {
    let mut spent_inputs = Vec::new();
    let mut descriptors_map: BTreeMap<Hash32, MultisigDescriptor> = BTreeMap::new();
    let mut indices: BTreeSet<u32> = BTreeSet::new();
    for rec in records {
        let derived = vault_keys
            .lookup_by_hash(&rec.utxo.output.addr_hash)
            .ok_or_else(|| FedError::InvalidRequest(missing_msg.into()))?;
        descriptors_map.insert(derived.addr_hash, derived.descriptor.clone());
        indices.insert(derived.index);
        spent_inputs.push(PartialInput {
            outpoint: rec.outpoint,
            utxo: rec.utxo.clone(),
        });
    }
    Ok((
        spent_inputs,
        descriptors_map.into_values().collect(),
        indices,
    ))
}

fn propose_and_sign_hot_tx(
    records: &[VaultUtxoRecord],
    outputs: Vec<Output>,
    vault_keys: &VaultKeyManager,
    missing_msg: &str,
) -> FedResult<(Transaction, Vec<PartialInput>, Vec<MultisigDescriptor>)> {
    let (spent_inputs, descriptors, indices) =
        collect_vault_inputs_and_descriptors(records.iter(), vault_keys, missing_msg)?;
    let mut ptx = PartialTx::propose(spent_inputs.clone(), outputs, descriptors.clone())?;
    for idx in indices {
        for (pk, sk) in vault_keys.hot_signing_keys_for_index(idx) {
            ptx.add_partial_sig(&pk, &sk)?;
        }
    }
    let tx = ptx.finalize()?;
    Ok((tx, spent_inputs, descriptors))
}

/// Result of assembling & signing a Hot Pool melt payout batch.
#[derive(Debug, Clone)]
pub struct SignedMeltBatch {
    pub tx: Transaction,
    pub txid: Hash32,
    pub spent_inputs: Vec<PartialInput>,
    pub input_descriptors: Vec<MultisigDescriptor>,
    pub change_descriptor: MultisigDescriptor,
    pub change_derivation_index: u32,
    pub change_amount_grains: u64,
    pub fee_grains: u64,
    pub total_payout_grains: u64,
}

/// Exported air-gapped Cold -> Hot refill request bundle (both Scruple `partial.json` and
/// `xslms1:p:` QR string for offline guardian cosigning).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColdRefillExport {
    pub partial_tx: PartialTx,
    pub partial_tx_json: String,
    pub xslms_qr: String,
    pub refill_amount_grains: u64,
    pub fee_grains: u64,
    pub target_hot_address: String,
    pub cold_change_address: Option<String>,
    /// Distinct Cold Reserve HD derivation indices (`COLD_VAULT_ACCOUNT = 0`) spent by
    /// `partial_tx`, enabling O(1) air-gapped signing from `cold_master_seed_once_hex`
    /// even when `federation.json` is not present on the offline machine.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_derivation_indices: Vec<u32>,
}

/// Assemble an unsigned Cold Reserve -> Hot Payout Pool refill `PartialTx` + `xslms1:p:` QR
/// matching Scruple's offline multisig QR workflow.
pub fn export_cold_to_hot_refill(
    network: Network,
    cold_utxos: &[VaultUtxoRecord],
    target_hot_addr: &DerivedVaultAddress,
    cold_change_addr: &DerivedVaultAddress,
    refill_amount_grains: u64,
    vault_keys: &VaultKeyManager,
    policy: &HotSignerPolicy,
) -> FedResult<ColdRefillExport> {
    if refill_amount_grains < DUST_FLOOR {
        return Err(FedError::InvalidRequest(format!(
            "refill amount {refill_amount_grains} below DUST_FLOOR {DUST_FLOOR}"
        )));
    }
    if target_hot_addr.tier != VaultTier::HotPayoutPool
        || cold_change_addr.tier != VaultTier::ColdReserve
    {
        return Err(FedError::InvalidRequest(
            "Cold->Hot refill requires HotPayoutPool target and ColdReserve change".into(),
        ));
    }

    // Deterministically select Cold UTXOs sorted by OutPoint.
    let mut candidates: Vec<&VaultUtxoRecord> = cold_utxos
        .iter()
        .filter(|u| u.tier == VaultTier::ColdReserve && u.mature && u.reserved_by_batch.is_none())
        .collect();
    candidates.sort_by_key(|u| u.outpoint);

    let mut selected = Vec::new();
    let mut total_in = 0u64;
    let mut fee = policy.min_tx_fee_grains;
    for rec in candidates {
        selected.push(rec);
        total_in = total_in.saturating_add(rec.utxo.output.amount);
        fee = estimate_multisig_tx_fee(
            selected.len(),
            2,
            vault_keys.threshold,
            vault_keys.guardians_total,
            policy,
        );
        if total_in >= refill_amount_grains.saturating_add(fee) {
            break;
        }
    }
    if total_in < refill_amount_grains.saturating_add(fee) {
        return Err(FedError::InvalidRequest(format!(
            "insufficient cold reserve balance: have {total_in}, need {}",
            refill_amount_grains.saturating_add(fee)
        )));
    }

    let mut outputs = vec![Output::new_v2(
        target_hot_addr.addr_hash,
        refill_amount_grains,
    )];
    let change = total_in - refill_amount_grains - fee;
    let cold_change_address = if change >= DUST_FLOOR {
        outputs.push(Output::new_v2(cold_change_addr.addr_hash, change));
        Some(cold_change_addr.address.clone())
    } else {
        None
    };
    let actual_fee =
        total_in - refill_amount_grains - if change >= DUST_FLOOR { change } else { 0 };

    let input_derivation_indices: Vec<u32> = selected
        .iter()
        .map(|rec| rec.derivation_index)
        .collect::<BTreeSet<u32>>()
        .into_iter()
        .collect();
    let (spent_inputs, descriptors, _) = collect_vault_inputs_and_descriptors(
        selected,
        vault_keys,
        "missing cold vault descriptor",
    )?;
    let partial_tx = PartialTx::propose(spent_inputs, outputs, descriptors)?;
    let partial_tx_json = serde_json::to_string_pretty(&partial_tx)
        .map_err(|e| FedError::MultisigQr(e.to_string()))?;
    let xslms_qr = partial_tx.to_xslms_qr(network)?;

    Ok(ColdRefillExport {
        partial_tx,
        partial_tx_json,
        xslms_qr,
        refill_amount_grains,
        fee_grains: actual_fee,
        target_hot_address: target_hot_addr.address.clone(),
        cold_change_address,
        input_derivation_indices,
    })
}

/// Sign every matching Cold Reserve multisig descriptor in `partial_tx` using a single guardian's
/// air-gapped 64-byte `cold_master_seed` (`COLD_VAULT_ACCOUNT = 0`).
///
/// Resolves derivation indices in fast-first order:
/// 1. Exact matches in `cold_pubkey_batches` (from `federation.json`, if supplied),
/// 2. Explicit `hint_indices` (from `ColdRefillExport::input_derivation_indices`),
/// 3. Fallback linear scan `0..max_scan_index` for any remaining unmatched descriptors.
///
/// Returns `(newly_added_sigs, matched_descriptors)`. Returns an error if the cold seed does not
/// belong to any multisig descriptor in `partial_tx`.
pub fn sign_cold_refill_partial_tx(
    partial_tx: &mut PartialTx,
    cold_seed: &[u8; 64],
    hint_indices: &[u32],
    cold_pubkey_batches: Option<&BTreeMap<u32, Vec<[u8; PK_LEN]>>>,
    max_scan_index: u32,
) -> FedResult<(usize, usize)> {
    partial_tx.validate()?;
    let target_hashes: BTreeSet<Hash32> = partial_tx
        .multisig_descriptors
        .iter()
        .map(|d| d.addr_hash())
        .collect::<FedResult<BTreeSet<Hash32>>>()?;
    if target_hashes.is_empty() {
        return Err(FedError::MultisigQr(
            "PartialTx contains no multisig descriptors to sign".into(),
        ));
    }

    let mut candidate_indices: Vec<u32> = Vec::new();
    let mut queued: BTreeSet<u32> = BTreeSet::new();
    let mut resolved_addrs_from_batches: BTreeSet<Hash32> = BTreeSet::new();

    if let Some(batches) = cold_pubkey_batches {
        // Infer threshold from the descriptors in partial_tx so we can match exact batch indices
        // in O(batches) without doing any SQIsign keygen during lookup.
        let thresholds: BTreeSet<u8> = partial_tx
            .multisig_descriptors
            .iter()
            .map(|d| d.threshold)
            .collect();
        for (&idx, pks) in batches {
            for &t in &thresholds {
                if let Ok(desc) = MultisigDescriptor::new(t, pks.clone()) {
                    if let Ok(ah) = desc.addr_hash() {
                        if target_hashes.contains(&ah) {
                            resolved_addrs_from_batches.insert(ah);
                            if queued.insert(idx) {
                                candidate_indices.push(idx);
                            }
                        }
                    }
                }
            }
        }
    }
    for &idx in hint_indices {
        if queued.insert(idx) {
            candidate_indices.push(idx);
        }
    }

    let mut matched_addrs: BTreeSet<Hash32> = BTreeSet::new();
    let mut added_total = 0usize;

    let try_index = |idx: u32,
                     ptx: &mut PartialTx,
                     matched: &mut BTreeSet<Hash32>,
                     added: &mut usize|
     -> FedResult<()> {
        let (pk, sk) = derive_multisig_keypair(cold_seed, COLD_VAULT_ACCOUNT, idx);
        let sk = Zeroizing::new(sk);
        let mut hits = Vec::new();
        for desc in &ptx.multisig_descriptors {
            if desc.pubkeys.contains(&pk) {
                hits.push(desc.addr_hash()?);
            }
        }
        if !hits.is_empty() {
            let n = ptx.add_partial_sig(&pk, sk.as_slice())?;
            *added += n;
            for ah in hits {
                matched.insert(ah);
            }
        }
        Ok(())
    };

    for idx in candidate_indices {
        try_index(idx, partial_tx, &mut matched_addrs, &mut added_total)?;
        if matched_addrs.len() == target_hashes.len() {
            break;
        }
    }

    // Only run the fallback linear scan when exact derivation indices were NOT already resolved
    // from `federation.json` or `ColdRefillExport::input_derivation_indices`. That way a mistyped
    // Cold seed fails immediately instead of running `max_scan_index` SQIsign keygens.
    let all_exact_known = resolved_addrs_from_batches.len() == target_hashes.len()
        || (!hint_indices.is_empty() && matched_addrs.is_empty());
    if matched_addrs.len() < target_hashes.len() && !all_exact_known {
        for idx in 0..max_scan_index {
            if queued.contains(&idx) {
                continue;
            }
            try_index(idx, partial_tx, &mut matched_addrs, &mut added_total)?;
            if matched_addrs.len() == target_hashes.len() {
                break;
            }
        }
    }

    if matched_addrs.is_empty() {
        return Err(FedError::Quorum(
            "cold master seed does not match any Cold Reserve multisig descriptor in PartialTx (check seed or pass --federation / increase --max-scan-index)".into(),
        ));
    }

    Ok((added_total, matched_addrs.len()))
}

/// Estimate byte size & fee for a canonical `TxAuth::Multisig` Scruple L1 transaction.
pub fn estimate_multisig_tx_fee(
    num_inputs: usize,
    num_outputs: usize,
    threshold: u8,
    guardians_total: u8,
    policy: &HotSignerPolicy,
) -> u64 {
    let auth_entry_bytes =
        4 + (guardians_total as usize) * PK_LEN + (threshold as usize) * (1 + SIG_LEN);
    // Conservative upper bound: 1 distinct auth entry per input.
    let est_bytes = 16 + num_inputs * 8 + num_outputs * 38 + num_inputs.max(1) * auth_entry_bytes;
    let fee = (est_bytes as u64).saturating_mul(policy.fee_rate_grains_per_byte);
    fee.max(policy.min_tx_fee_grains)
}

// ---------------------------------------------------------------------------
// v0.2 Distributed Single-Guardian Key Ceremony Helpers
// ---------------------------------------------------------------------------

/// Public bundle exported by an individual guardian server during the distributed setup ceremony.
///
/// Contains ZERO secret material; `N` independent guardian operators exchange their
/// `GuardianPublicBundle` JSON files to deterministically assemble identical federation configs,
/// `federation_id`, Cold Reserve `xsl2:` vault addresses, and Hot Payout Pool `xsl2:` addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianPublicBundle {
    pub guardian_id: u8,
    pub name: String,
    pub api_url: String,
    pub peer_url: String,
    #[serde(with = "hex_bytes")]
    pub mldsa65_pk: Vec<u8>,
    #[serde(with = "hex83")]
    pub cold_master_pk: [u8; PK_LEN],
    #[serde(with = "hex83")]
    pub hot_master_pk: [u8; PK_LEN],
    #[serde(with = "hex83_vec")]
    pub cold_pubkey_batch: Vec<[u8; PK_LEN]>,
    #[serde(with = "hex83_vec")]
    pub hot_pubkey_batch: Vec<[u8; PK_LEN]>,
    pub hot_hd_count: u32,
    pub cold_hd_count: u32,
}

impl GuardianPublicBundle {
    /// Convert to the canonical SIP-0002 `GuardianDescriptor` (using `api_url` for client discovery).
    pub fn to_descriptor(&self) -> GuardianDescriptor {
        GuardianDescriptor {
            guardian_id: self.guardian_id,
            name: self.name.clone(),
            url: self.api_url.clone(),
            mldsa65_pk: self.mldsa65_pk.clone(),
            cold_master_pk: self.cold_master_pk,
            hot_master_pk: self.hot_master_pk,
        }
    }
}

/// Private online key file persisted ONLY on this guardian's own server (`chmod 600`).
///
/// Contains ONLY this guardian's 1 ML-DSA-65 BFT seed and 1 Hot SQIsign master seed.
/// NEVER contains Cold Reserve seeds or any other guardian's keys!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalGuardianSecretFile {
    pub guardian_id: u8,
    pub name: String,
    pub api_url: String,
    pub peer_url: String,
    pub mldsa65_seed_hex: String,
    pub hot_master_seed_hex: String,
}

impl LocalGuardianSecretFile {
    pub fn decode_mldsa65_keypair(&self) -> FedResult<GuardianBftKeypair> {
        let raw = Zeroizing::new(
            hex::decode(self.mldsa65_seed_hex.trim())
                .map_err(|e| FedError::Quorum(format!("bad mldsa65_seed_hex: {e}")))?,
        );
        if raw.len() != 32 {
            return Err(FedError::Quorum(
                "mldsa65_seed_hex must decode to 32 bytes".into(),
            ));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&raw);
        Ok(GuardianBftKeypair::from_seed(self.guardian_id, &seed))
    }

    pub fn decode_hot_master_seed(&self) -> FedResult<Zeroizing<[u8; 64]>> {
        let raw = Zeroizing::new(
            hex::decode(self.hot_master_seed_hex.trim())
                .map_err(|e| FedError::InvalidRequest(format!("bad hot_master_seed_hex: {e}")))?,
        );
        if raw.len() != 64 {
            return Err(FedError::InvalidRequest(
                "hot_master_seed_hex must be 64 bytes".into(),
            ));
        }
        let mut seed = Zeroizing::new([0u8; 64]);
        seed.copy_from_slice(&raw);
        Ok(seed)
    }
}

/// Generate ONLY this single guardian's 3 post-quantum keys locally using OS entropy:
/// 1. Air-gapped Cold SQIsign master seed (returned as `Zeroizing<[u8; 64]>` for offline backup
///    and NEVER written into `LocalGuardianSecretFile`),
/// 2. Online Hot SQIsign master seed (`LocalGuardianSecretFile`),
/// 3. Online ML-DSA-65 BFT consensus seed (`LocalGuardianSecretFile`).
///
/// Also returns the shareable `GuardianPublicBundle` containing pre-derived Cold & Hot pubkey batches.
pub fn generate_local_guardian_keys(
    guardian_id: u8,
    name: impl Into<String>,
    api_url: impl Into<String>,
    peer_url: impl Into<String>,
    cold_hd_count: u32,
    hot_hd_count: u32,
) -> FedResult<(
    Zeroizing<[u8; 64]>,
    LocalGuardianSecretFile,
    GuardianPublicBundle,
)> {
    let mut cold_seed = Zeroizing::new([0u8; 64]);
    let mut hot_seed = Zeroizing::new([0u8; 64]);
    let mut mldsa_seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(cold_seed.as_mut());
    OsRng.fill_bytes(hot_seed.as_mut());
    OsRng.fill_bytes(mldsa_seed.as_mut());
    generate_local_guardian_keys_from_seeds(
        guardian_id,
        name,
        api_url,
        peer_url,
        cold_hd_count,
        hot_hd_count,
        *cold_seed,
        *hot_seed,
        *mldsa_seed,
    )
}

/// Deterministic variant of [`generate_local_guardian_keys`] for reproducible ceremonies & tests.
#[allow(clippy::too_many_arguments)]
pub fn generate_local_guardian_keys_from_seeds(
    guardian_id: u8,
    name: impl Into<String>,
    api_url: impl Into<String>,
    peer_url: impl Into<String>,
    cold_hd_count: u32,
    hot_hd_count: u32,
    cold_seed: [u8; 64],
    hot_seed: [u8; 64],
    mldsa_seed: [u8; 32],
) -> FedResult<(
    Zeroizing<[u8; 64]>,
    LocalGuardianSecretFile,
    GuardianPublicBundle,
)> {
    let cold_count = cold_hd_count.max(1);
    let hot_count = hot_hd_count.max(1);
    let name = name.into();
    let api_url = api_url.into();
    let peer_url = peer_url.into();

    let bft_kp = GuardianBftKeypair::from_seed(guardian_id, &mldsa_seed);
    let mut cold_pubkey_batch = Vec::with_capacity(cold_count as usize);
    for idx in 0..cold_count {
        cold_pubkey_batch.push(derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, idx));
    }
    let mut hot_pubkey_batch = Vec::with_capacity(hot_count as usize);
    for idx in 0..hot_count {
        hot_pubkey_batch.push(derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, idx));
    }

    let secret_file = LocalGuardianSecretFile {
        guardian_id,
        name: name.clone(),
        api_url: api_url.clone(),
        peer_url: peer_url.clone(),
        mldsa65_seed_hex: hex::encode(mldsa_seed),
        hot_master_seed_hex: hex::encode(hot_seed),
    };
    let bundle = GuardianPublicBundle {
        guardian_id,
        name,
        api_url,
        peer_url,
        mldsa65_pk: bft_kp.public_key.to_vec(),
        cold_master_pk: cold_pubkey_batch[0],
        hot_master_pk: hot_pubkey_batch[0],
        cold_pubkey_batch,
        hot_pubkey_batch,
        hot_hd_count: hot_count,
        cold_hd_count: cold_count,
    };
    Ok((Zeroizing::new(cold_seed), secret_file, bundle))
}

fn transpose_tier_batches(
    sorted_bundles: &[GuardianPublicBundle],
    count: usize,
    tier_field: &str,
    get_batch: impl Fn(&GuardianPublicBundle) -> &[[u8; PK_LEN]],
) -> FedResult<BTreeMap<u32, Vec<[u8; PK_LEN]>>> {
    let mut batches = BTreeMap::new();
    for idx in 0..count {
        let mut pks = Vec::with_capacity(sorted_bundles.len());
        for b in sorted_bundles {
            let pk = get_batch(b)[idx];
            if pk == [0u8; PK_LEN] || validate_public_key_curve(&pk).is_err() {
                return Err(FedError::InvalidRequest(format!(
                    "guardian {} has invalid SQIsign curve in {tier_field}[{idx}]",
                    b.guardian_id
                )));
            }
            pks.push(pk);
        }
        batches.insert(idx as u32, pks);
    }
    Ok(batches)
}

/// Transpose per-guardian [`GuardianPublicBundle`]s (sorted by `guardian_id`) into per-index
/// `(cold_pubkey_batches, hot_pubkey_batches)` maps, curve-validating EVERY pre-derived Cold & Hot
/// SQIsign public key across `0..min_cold` and `0..min_hot` (not just index 0!).
#[allow(clippy::type_complexity)]
pub fn transpose_pubkey_batches(
    bundles: &[GuardianPublicBundle],
) -> FedResult<(
    BTreeMap<u32, Vec<[u8; PK_LEN]>>,
    BTreeMap<u32, Vec<[u8; PK_LEN]>>,
)> {
    let mut sorted_bundles = bundles.to_vec();
    sorted_bundles.sort_by_key(|b| b.guardian_id);

    let min_cold = sorted_bundles
        .iter()
        .map(|b| b.cold_pubkey_batch.len())
        .min()
        .unwrap_or(0);
    let min_hot = sorted_bundles
        .iter()
        .map(|b| b.hot_pubkey_batch.len())
        .min()
        .unwrap_or(0);
    if min_cold == 0 || min_hot == 0 {
        return Err(FedError::InvalidRequest(
            "every GuardianPublicBundle must include at least 1 cold and 1 hot pre-derived pubkey"
                .into(),
        ));
    }

    let cold_batches =
        transpose_tier_batches(&sorted_bundles, min_cold, "cold_pubkey_batch", |b| {
            &b.cold_pubkey_batch
        })?;
    let hot_batches = transpose_tier_batches(&sorted_bundles, min_hot, "hot_pubkey_batch", |b| {
        &b.hot_pubkey_batch
    })?;
    Ok((cold_batches, hot_batches))
}

/// Combine all `N` exchanged `GuardianPublicBundle`s + this server's `LocalGuardianSecretFile`
/// into `(Vec<GuardianDescriptor>, GuardianQuorum, VaultKeyManager)` ready to construct a
/// distributed single-key `FederationEngine`.
pub fn build_single_guardian_setup(
    network: Network,
    threshold: u8,
    bundles: &[GuardianPublicBundle],
    local_secret: &LocalGuardianSecretFile,
) -> FedResult<(Vec<GuardianDescriptor>, GuardianQuorum, VaultKeyManager)> {
    let n = u8::try_from(bundles.len())
        .map_err(|_| FedError::InvalidRequest("guardian bundle count exceeds u8::MAX".into()))?;
    validate_bft_quorum_numbers(threshold, n)?;

    let mut sorted_bundles = bundles.to_vec();
    sorted_bundles.sort_by_key(|b| b.guardian_id);

    // Validates every Cold & Hot SQIsign public key curve across 0..min_cold and 0..min_hot;
    // `from_single_guardian_hot_seed` then validates & indexes every `MultisigDescriptor`.
    let (cold_batches, hot_batches) = transpose_pubkey_batches(&sorted_bundles)?;

    let descriptors: Vec<GuardianDescriptor> = sorted_bundles
        .iter()
        .map(GuardianPublicBundle::to_descriptor)
        .collect();
    let local_bft_kp = local_secret.decode_mldsa65_keypair()?;
    let quorum = GuardianQuorum::new_single_local(threshold, &descriptors, local_bft_kp)?;
    let local_hot_seed = local_secret.decode_hot_master_seed()?;
    let vault_keys = VaultKeyManager::from_single_guardian_hot_seed(
        network,
        threshold,
        n,
        cold_batches,
        hot_batches,
        local_secret.guardian_id,
        *local_hot_seed,
    )?;

    Ok((descriptors, quorum, vault_keys))
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple_cash_core::ADDR_VERSION_SQISIGN_L1;

    #[test]
    fn isolated_hot_signer_enforces_rate_limits_and_conservation_circuit_breaker() {
        let cold_seeds = [[0x11u8; 64], [0x22u8; 64], [0x33u8; 64], [0x44u8; 64]];
        let hot_seeds = vec![[0x51u8; 64], [0x52u8; 64], [0x53u8; 64], [0x54u8; 64]];
        let mut vault =
            VaultKeyManager::from_seeds_for_setup(Network::Testnet, 3, &cold_seeds, hot_seeds, 4)
                .unwrap();

        let hot0 = vault.derive_address(VaultTier::HotPayoutPool, 0).unwrap();
        assert!(hot0.address.starts_with("txsl1z"));

        let hot_utxo = VaultUtxoRecord {
            tier: VaultTier::HotPayoutPool,
            derivation_index: 0,
            outpoint: OutPoint {
                height: 10,
                tx_index: 0,
                out_index: 0,
            },
            utxo: Utxo {
                txid: [0xAA; 32],
                output: Output::new_v2(hot0.addr_hash, 10_000_000),
                is_coinbase: false,
            },
            mature: true,
            reserved_by_batch: None,
        };

        let policy = HotSignerPolicy {
            hot_pool_cap_grains: 50_000_000,
            hot_refill_threshold_grains: 5_000_000,
            hot_hourly_rate_limit_grains: 2_000_000,
            hot_daily_rate_limit_grains: 5_000_000,
            ..HotSignerPolicy::default()
        };
        let mut signer = IsolatedHotSigner::new(policy);

        // 1. Valid melt batch under limits & solvent succeeds.
        let ok_melt = ApprovedMeltPayout {
            quote_id: "mq_1".into(),
            recipient_addr_version: ADDR_VERSION_SQISIGN_L1,
            recipient_addr_hash: [0x99; 32],
            payout_amount_grains: 1_500_000,
            fee_reserve_grains: 50_000,
            bind_digest: [0x77; 32],
            nullifiers_locked: true,
        };
        let solvent = ConservationInputs {
            confirmed_cold_utxos_grains: 90_000_000,
            confirmed_hot_utxos_grains: 10_000_000,
            total_minted_grains: 100_000_000,
            total_confirmed_melted_grains: 0,
            total_swap_fees_grains: 0,
            inflight_mined_melt_liabilities_grains: 0,
        };
        let signed = signer
            .authorize_and_sign_melt_batch(
                1_800_000_000,
                solvent,
                std::slice::from_ref(&ok_melt),
                std::slice::from_ref(&hot_utxo),
                &hot0,
                &vault,
            )
            .unwrap();
        assert_eq!(signed.total_payout_grains, 1_500_000);
        assert!(!signer.is_tripped());

        // 2. Second melt exceeding hourly rate limit (1.5M + 1.0M > 2.0M) trips circuit breaker!
        let over_limit_melt = ApprovedMeltPayout {
            quote_id: "mq_2".into(),
            payout_amount_grains: 1_000_000,
            ..ok_melt.clone()
        };
        let err = signer
            .authorize_and_sign_melt_batch(
                1_800_000_100,
                solvent,
                &[over_limit_melt],
                std::slice::from_ref(&hot_utxo),
                &hot0,
                &vault,
            )
            .unwrap_err();
        assert!(matches!(err, FedError::CircuitBreakerTripped(_)));
        assert!(signer.is_tripped());

        // 3. Reset & verify deficit in global conservation invariant trips circuit breaker!
        signer.reset_circuit_breaker();
        let insolvent = ConservationInputs {
            confirmed_cold_utxos_grains: 50_000_000,
            confirmed_hot_utxos_grains: 10_000_000,
            total_minted_grains: 100_000_000,
            total_confirmed_melted_grains: 0,
            total_swap_fees_grains: 0,
            inflight_mined_melt_liabilities_grains: 0,
        };
        let err2 = signer
            .authorize_and_sign_melt_batch(
                1_800_010_000,
                insolvent,
                &[ok_melt],
                &[hot_utxo],
                &hot0,
                &vault,
            )
            .unwrap_err();
        assert!(matches!(err2, FedError::CircuitBreakerTripped(_)));
        assert!(signer.is_tripped());
    }

    #[test]
    fn cold_to_hot_refill_exports_valid_xslms_qr_and_json() {
        let cold_seeds = [[0x01u8; 64], [0x02u8; 64], [0x03u8; 64], [0x04u8; 64]];
        let hot_seeds = vec![[0x11u8; 64], [0x12u8; 64], [0x13u8; 64], [0x14u8; 64]];
        // Unsafe 2-of-4 BFT quorum must be rejected by VaultKeyManager.
        assert!(VaultKeyManager::from_seeds_for_setup(
            Network::Mainnet,
            2,
            &cold_seeds,
            hot_seeds.clone(),
            4
        )
        .is_err());
        let mut vault =
            VaultKeyManager::from_seeds_for_setup(Network::Mainnet, 3, &cold_seeds, hot_seeds, 4)
                .unwrap();

        let cold0 = vault.derive_address(VaultTier::ColdReserve, 0).unwrap();
        let cold1 = vault.derive_address(VaultTier::ColdReserve, 1).unwrap();
        let hot0 = vault.derive_address(VaultTier::HotPayoutPool, 0).unwrap();

        let cold_utxo = VaultUtxoRecord {
            tier: VaultTier::ColdReserve,
            derivation_index: 0,
            outpoint: OutPoint {
                height: 50,
                tx_index: 1,
                out_index: 0,
            },
            utxo: Utxo {
                txid: [0xCC; 32],
                output: Output::new_v2(cold0.addr_hash, 50_000_000),
                is_coinbase: false,
            },
            mature: true,
            reserved_by_batch: None,
        };

        let export = export_cold_to_hot_refill(
            Network::Mainnet,
            &[cold_utxo],
            &hot0,
            &cold1,
            10_000_000,
            &vault,
            &HotSignerPolicy::default(),
        )
        .unwrap();
        assert!(export.xslms_qr.starts_with("xslms1:p:"));
        assert!(export.target_hot_address.starts_with("xsl1z"));
        let (net, decoded) = PartialTx::from_xslms_qr(&export.xslms_qr).unwrap();
        assert_eq!(net, Network::Mainnet);
        assert_eq!(decoded, export.partial_tx);
    }
}
