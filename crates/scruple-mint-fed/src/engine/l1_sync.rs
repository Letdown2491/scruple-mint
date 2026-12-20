//! L1 synchronization, batched RPC helpers, unified deposit candidate scanning, supplemental
//! quote splitting, and distributed guardian observation collectors.

use std::collections::{BTreeMap, BTreeSet};

use scruple_cash_core::{
    blake3_domain, compute_mint_quote_attestation_digest_for, GuardianSignature, Hash32,
    MintQuoteState, TreeState, DUST_FLOOR,
};

use crate::bft::StarkVerifier;
use crate::distributed::{DepositObservation, FastConfReorgObservation, TxConfirmObservation};
use crate::error::FedResult;
use crate::l1_tx::{OutPoint, Transaction};
use crate::rpc_client::{AddressHistoryEntry, ScrupleL1Rpc, SpendableUtxo};
use crate::storage::{
    FedStorage, MeltBatchState, StoredDepositQuote, StoredFederationState, VaultTransferState,
};
use crate::vault::{VaultTier, VaultUtxoRecord};

use super::melt_batch::{clear_pending_rbf, find_change_output};
use super::{
    commit_wtx, EngineMutable, FederationEngine, L1SyncReport, ADDRESS_HISTORY_BATCH_CHUNK,
    ADDRESS_HISTORY_PAGE_LIMIT, MAX_DEPOSIT_SPLIT_CHUNKS, UTXOS_BATCH_CHUNK,
};

pub(super) struct QuoteDepositScan {
    pub(super) needed: u64,
    pub(super) ready_amount: u64,
    pub(super) ready_min_confs: Option<u64>,
    pub(super) ready_primary_txid: Option<(Hash32, u64)>,
    pub(super) ready_outpoints: Vec<(Hash32, u32)>,
    pub(super) ready_txids: Vec<Hash32>,
    pub(super) best_pending_confirmed: Option<(Hash32, u64, u64)>,
    pub(super) best_mempool: Option<(Hash32, u64, bool)>,
}

impl<R: ScrupleL1Rpc, V: StarkVerifier> FederationEngine<R, V> {
    // -----------------------------------------------------------------------
    // 1. Single-Host Full L1 Sync (§6.2, §6.4, §8.6)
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
        let ds_txids: BTreeSet<String> = self
            .rpc
            .dsproofs()?
            .into_iter()
            .map(|d| d.original_txid)
            .collect();

        // 1. Sync Cold & Hot vault UTXOs from L1 (preserving active reservations even across reorgs, C5).
        let (synced_utxos, new_outpoints, cold_bal, hot_bal) =
            self.sync_vault_utxos_locked(&guard)?;
        report.cold_vault_balance_grains = cold_bal;
        report.hot_pool_balance_grains = hot_bal;

        // 2. Sync deposit quotes (including 30-day late deposits, top-ups, auto-split, & fast-conf reorgs).
        self.sync_deposits_single_host(
            &mut guard,
            &mut state,
            &synced_utxos,
            &ds_txids,
            chain_info.coinbase_maturity,
            &mut report,
        )?;

        // In distributed BFT mode, unpaid melt expiry runs deterministically inside `AdvanceClock`
        // across all replicas; only run local melt expiry here in standalone single-process mode.
        if !self.quorum.is_distributed_single_key() {
            let wtx = self.storage.begin_write()?;
            let expired_melts =
                FedStorage::expire_unpaid_melts_in_wtx(&wtx, state.epoch_timestamp)?;
            if expired_melts > 0 {
                commit_wtx(wtx)?;
            }
        }

        // 2b. Reconcile pending Cold -> Hot refills and Hot -> Cold surplus sweeps (H7 + C5 WAL).
        self.reconcile_vault_transfers(state.epoch_timestamp, &new_outpoints, &mut report)?;

        // 3. Track in-flight melt batches (WAL reconciliation, finalization, retry/RBF, anti-zombie).
        self.reconcile_melt_batches(&mut guard, &mut state, &mut report)?;

        // 4. H8: Automatically prune any RETIRED Merkle tree past `sunset_unix` with zero pending
        //    nullifiers or in-flight melts targeting it.
        for tm in self.storage.list_all_tree_metas()? {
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

    fn sync_vault_utxos_locked(
        &self,
        guard: &EngineMutable,
    ) -> FedResult<(Vec<VaultUtxoRecord>, BTreeSet<OutPoint>, u64, u64)> {
        let existing_utxos = self.storage.list_vault_utxos()?;
        let active_reservations = self.active_utxo_reservations()?;
        let tracked_hashes = guard.vault_keys.tracked_addr_hashes(None);
        let l1_utxos = self.fetch_batched_utxos(&tracked_hashes)?;

        let (synced_utxos, new_outpoints, cold_balance, hot_balance, _) =
            Self::build_synced_utxo_records(guard, l1_utxos, &active_reservations, None);

        let wtx = self.storage.begin_write()?;
        for old in &existing_utxos {
            if !new_outpoints.contains(&old.outpoint) {
                FedStorage::remove_vault_utxo_in_wtx(&wtx, &old.outpoint)?;
            }
        }
        for rec in &synced_utxos {
            FedStorage::write_vault_utxo_in_wtx(&wtx, rec)?;
        }
        commit_wtx(wtx)?;

        Ok((synced_utxos, new_outpoints, cold_balance, hot_balance))
    }

    #[allow(clippy::type_complexity)]
    fn build_synced_utxo_records(
        guard: &EngineMutable,
        l1_utxos: Vec<SpendableUtxo>,
        active_reservations: &BTreeMap<OutPoint, String>,
        tip_height_for_confs: Option<u64>,
    ) -> (
        Vec<VaultUtxoRecord>,
        BTreeSet<OutPoint>,
        u64,
        u64,
        BTreeMap<Hash32, (u64, u64, Hash32)>,
    ) {
        let mut cold_balance = 0u64;
        let mut hot_balance = 0u64;
        let mut synced_utxos = Vec::with_capacity(l1_utxos.len());
        let mut new_outpoints = BTreeSet::new();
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
                if let Some(tip_height) = tip_height_for_confs {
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
        (
            synced_utxos,
            new_outpoints,
            cold_balance,
            hot_balance,
            confirmed_by_addr,
        )
    }

    fn sync_deposits_single_host(
        &self,
        guard: &mut EngineMutable,
        state: &mut StoredFederationState,
        synced_utxos: &[VaultUtxoRecord],
        ds_txids: &BTreeSet<String>,
        coinbase_maturity: u64,
        report: &mut L1SyncReport,
    ) -> FedResult<()> {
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

        let mut addrs_with_uncredited_utxo: BTreeSet<Hash32> = BTreeSet::new();
        for rec in synced_utxos {
            if self
                .storage
                .is_deposit_outpoint_credited(&rec.utxo.txid, rec.outpoint.out_index)?
                .is_none()
            {
                addrs_with_uncredited_utxo.insert(rec.utxo.output.addr_hash);
            }
        }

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
                let mut orphaned = false;
                for txid in quote_credited_txids(&q) {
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

            let scan = self.scan_quote_deposit_candidates(
                &q,
                &addr_hex,
                history,
                now,
                state.fast_confirmations_paused,
                coinbase_maturity,
                &fed_txids,
                ds_txids,
                false,
                Some(&newly_claimed_outpoints),
            )?;

            // Handle additional confirmed deposits on already-Paid or already-Issued quotes (#4),
            // auto-splitting oversized deposits (> max_mint_grains) into <= max_mint_grains quotes.
            if matches!(q.state, MintQuoteState::Paid | MintQuoteState::Issued) {
                let max_confirmable = self.max_confirmable_deposit_grains();
                if scan.ready_amount > max_confirmable && !scan.ready_outpoints.is_empty() {
                    report.deposits_exceeding_split_cap += 1;
                    eprintln!(
                        "[scruple-mint] warning: top-up deposit on quote {} ({} grains) exceeds auto-split cap ({max_confirmable} grains = {MAX_DEPOSIT_SPLIT_CHUNKS} x max_mint_grains); manual intervention required",
                        q.quote_id, scan.ready_amount
                    );
                } else if scan.ready_amount >= self.config.limits.min_mint_grains
                    && scan.ready_amount <= max_confirmable
                    && !scan.ready_outpoints.is_empty()
                {
                    let confs = scan.ready_min_confs.unwrap_or(std_confs);
                    let primary_txid = scan
                        .ready_primary_txid
                        .map(|(t, _)| t)
                        .unwrap_or(scan.ready_outpoints[0].0);
                    let (primary_new_credit, supplementals) = plan_confirm_deposit_chunks(
                        &q.quote_id,
                        q.state,
                        q.credited_grains,
                        scan.ready_amount,
                        &scan.ready_outpoints,
                        self.config.limits.min_mint_grains,
                        self.config.limits.max_mint_grains,
                    );
                    if let Some(new_credited) = primary_new_credit {
                        q.credited_grains = new_credited;
                        for txid in scan.ready_txids {
                            if !q.credited_l1_txids.contains(&txid) {
                                q.credited_l1_txids.push(txid);
                            }
                        }
                        newly_claimed_outpoints.extend(scan.ready_outpoints.iter().copied());
                        credited_outpoints_to_mark.push((q.quote_id.clone(), scan.ready_outpoints));
                        report.deposits_paid += 1;
                        deposit_updates.push(q);
                    } else if let Some((first_sup_id, _)) = supplementals.first() {
                        if self.storage.load_deposit(first_sup_id)?.is_none() {
                            let mark_qid = first_sup_id.clone();
                            let created_sups = self.create_signed_supplementals(
                                &mut q,
                                supplementals,
                                confs,
                                now,
                                primary_txid,
                                &scan.ready_txids,
                            )?;
                            newly_claimed_outpoints.extend(scan.ready_outpoints.iter().copied());
                            credited_outpoints_to_mark.push((mark_qid, scan.ready_outpoints));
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

            if scan.ready_amount > 0 {
                if let Some((txid, _)) = scan.ready_primary_txid {
                    q.l1_txid = Some(txid);
                }
                q.confirmations = scan.ready_min_confs.unwrap_or(scan.needed);
                let max_confirmable = self.max_confirmable_deposit_grains();
                if scan.ready_amount > max_confirmable && !scan.ready_outpoints.is_empty() {
                    report.deposits_exceeding_split_cap += 1;
                    eprintln!(
                        "[scruple-mint] warning: deposit on quote {} ({} grains) exceeds auto-split cap ({max_confirmable} grains = {MAX_DEPOSIT_SPLIT_CHUNKS} x max_mint_grains); manual intervention required",
                        q.quote_id, scan.ready_amount
                    );
                }
                let within_bounds = scan.ready_amount >= self.config.limits.min_mint_grains
                    && scan.ready_amount <= max_confirmable;
                if within_bounds {
                    let was_expired = q.state == MintQuoteState::Expired;
                    let (primary_new_credit, supplementals) = plan_confirm_deposit_chunks(
                        &q.quote_id,
                        q.state,
                        q.credited_grains,
                        scan.ready_amount,
                        &scan.ready_outpoints,
                        self.config.limits.min_mint_grains,
                        self.config.limits.max_mint_grains,
                    );
                    let primary_txid = q.l1_txid.unwrap_or(scan.ready_outpoints[0].0);
                    q.state = MintQuoteState::Paid;
                    q.credited_grains = primary_new_credit.unwrap_or(scan.ready_amount);
                    q.used_fast_confirmations = scan.needed < std_confs;
                    q.credited_l1_txids = scan.ready_txids.clone();
                    let confs = q.confirmations;
                    let created_sups = self.create_signed_supplementals(
                        &mut q,
                        supplementals,
                        confs,
                        now,
                        primary_txid,
                        &scan.ready_txids,
                    )?;
                    newly_claimed_outpoints.extend(scan.ready_outpoints.iter().copied());
                    credited_outpoints_to_mark.push((q.quote_id.clone(), scan.ready_outpoints));
                    if was_expired {
                        report.late_deposits_reopened += 1;
                    }
                    report.deposits_paid += 1;
                    deposit_updates.push(q);
                    deposit_updates.extend(created_sups);
                    continue;
                } else if Self::record_seen_or_updated_progress(
                    &mut q,
                    prev_confs,
                    prev_txid,
                    now,
                    report,
                    &mut deposit_updates,
                ) {
                    continue;
                }
            } else if let Some((txid, _amount, confs)) = scan.best_pending_confirmed {
                q.l1_txid = Some(txid);
                q.confirmations = confs;
                if Self::record_seen_or_updated_progress(
                    &mut q,
                    prev_confs,
                    prev_txid,
                    now,
                    report,
                    &mut deposit_updates,
                ) {
                    continue;
                }
            } else if let Some((txid, _amount, has_ds)) = scan.best_mempool {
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
                FedStorage::write_fed_state(&wtx, state)?;
            }
            if signer_dirty {
                FedStorage::write_hot_signer_in_wtx(&wtx, &guard.hot_signer)?;
            }
            commit_wtx(wtx)?;
        }
        Ok(())
    }

    fn record_seen_or_updated_progress(
        q: &mut StoredDepositQuote,
        prev_confs: u64,
        prev_txid: Option<Hash32>,
        now: u64,
        report: &mut L1SyncReport,
        deposit_updates: &mut Vec<StoredDepositQuote>,
    ) -> bool {
        if q.state == MintQuoteState::Unpaid {
            q.state = MintQuoteState::SeenMempool;
            report.deposits_seen_mempool += 1;
            deposit_updates.push(q.clone());
            true
        } else if matches!(
            q.state,
            MintQuoteState::SeenMempool | MintQuoteState::Expired
        ) && (q.state == MintQuoteState::Expired || now <= q.expiry_unix)
            && (q.confirmations != prev_confs || q.l1_txid != prev_txid)
        {
            deposit_updates.push(q.clone());
            true
        } else {
            false
        }
    }

    fn create_signed_supplementals(
        &self,
        parent: &mut StoredDepositQuote,
        supplementals: Vec<(String, u64)>,
        confirmations: u64,
        now: u64,
        primary_txid: Hash32,
        credited_l1_txids: &[Hash32],
    ) -> FedResult<Vec<StoredDepositQuote>> {
        let mut created = Vec::with_capacity(supplementals.len());
        for (sup_id, chunk_grains) in supplementals {
            let mq_digest = compute_mint_quote_attestation_digest_for(
                &self.federation_id,
                &sup_id,
                &parent.address,
                chunk_grains,
                parent.expiry_unix,
                parent.claim_pubkey.as_ref(),
            );
            let guardian_sigs = self.sign_quorum_or_local(&mq_digest)?;
            let sup = self.build_supplemental_deposit_quote(
                parent,
                sup_id.clone(),
                chunk_grains,
                confirmations,
                now,
                primary_txid,
                credited_l1_txids.to_vec(),
                guardian_sigs,
            );
            if !parent.additional_quote_ids.contains(&sup_id) {
                parent.additional_quote_ids.push(sup_id);
            }
            created.push(sup);
        }
        Ok(created)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_supplemental_deposit_quote(
        &self,
        parent: &StoredDepositQuote,
        sup_id: String,
        chunk_grains: u64,
        confirmations: u64,
        created_unix: u64,
        primary_txid: Hash32,
        credited_l1_txids: Vec<Hash32>,
        guardian_sigs: Vec<GuardianSignature>,
    ) -> StoredDepositQuote {
        StoredDepositQuote {
            quote_id: sup_id,
            tier: parent.tier,
            derivation_index: parent.derivation_index,
            address: parent.address.clone(),
            addr_hash: parent.addr_hash,
            requested_amount_grains: chunk_grains,
            credited_grains: chunk_grains,
            confirmations,
            required_confirmations: self.config.l1_policy.standard_confirmations,
            state: MintQuoteState::Paid,
            created_unix,
            expiry_unix: parent.expiry_unix,
            monitor_until_unix: parent.monitor_until_unix,
            l1_txid: Some(primary_txid),
            used_fast_confirmations: false,
            fast_reorg_absorbed: false,
            issued_request_hash: None,
            issued_response: None,
            claim_pubkey: parent.claim_pubkey,
            guardian_sigs,
            credited_l1_txids,
            additional_quote_ids: Vec::new(),
        }
    }

    fn reconcile_vault_transfers(
        &self,
        now: u64,
        new_outpoints: &BTreeSet<OutPoint>,
        report: &mut L1SyncReport,
    ) -> FedResult<()> {
        let persist_vt =
            |vt: &crate::storage::StoredVaultTransfer, release: bool| -> FedResult<()> {
                let wtx = self.storage.begin_write()?;
                FedStorage::write_vault_transfer_in_wtx(&wtx, vt)?;
                if release {
                    FedStorage::release_batch_utxo_reservations_in_wtx(&wtx, &vt.transfer_id)?;
                }
                commit_wtx(wtx)
            };
        for mut vt in self.storage.list_vault_transfers()? {
            match vt.state {
                VaultTransferState::Confirmed | VaultTransferState::Expired => continue,
                VaultTransferState::PendingExport => {
                    let spent_on_l1 = !vt.reserved_outpoints.is_empty()
                        && vt
                            .reserved_outpoints
                            .iter()
                            .all(|op| !new_outpoints.contains(op));
                    if spent_on_l1 || now > vt.expiry_epoch_ts {
                        vt.state = if spent_on_l1 {
                            report.vault_transfers_confirmed += 1;
                            VaultTransferState::Confirmed
                        } else {
                            VaultTransferState::Expired
                        };
                        persist_vt(&vt, true)?;
                    }
                }
                VaultTransferState::Broadcasting | VaultTransferState::Broadcast => {
                    let Some(txid) = vt.l1_txid else {
                        continue;
                    };
                    match self.rpc.get_tx(&txid)? {
                        Some(info) if info.status == "confirmed" => {
                            vt.state = VaultTransferState::Confirmed;
                            persist_vt(&vt, true)?;
                            report.vault_transfers_confirmed += 1;
                        }
                        Some(_) if vt.state == VaultTransferState::Broadcasting => {
                            vt.state = VaultTransferState::Broadcast;
                            persist_vt(&vt, false)?;
                        }
                        Some(_) => {}
                        None if now > vt.expiry_epoch_ts => {
                            vt.state = VaultTransferState::Expired;
                            persist_vt(&vt, true)?;
                        }
                        None => {
                            if let Some(raw) = &vt.raw_tx_bytes {
                                if let Ok(tx) = Transaction::from_bytes(raw) {
                                    if self.rpc.submit_tx(&tx, false).is_ok()
                                        && vt.state == VaultTransferState::Broadcasting
                                    {
                                        vt.state = VaultTransferState::Broadcast;
                                        persist_vt(&vt, false)?;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn handle_missing_batch_tx(
        &self,
        guard: &mut EngineMutable,
        state: &mut StoredFederationState,
        batch: &mut crate::storage::StoredMeltBatch,
        promote_to_broadcast: bool,
        report: &mut L1SyncReport,
    ) -> FedResult<()> {
        let now = state.epoch_timestamp;
        if now.saturating_sub(batch.broadcast_epoch_ts) >= self.config.l1_policy.melt_timeout_secs {
            self.initiate_anti_zombie_invalidation(guard, state, batch, false)?;
            report.batches_invalidating += 1;
        } else {
            let tx = batch.decode_tx()?;
            if self.rpc.submit_tx(&tx, false).is_ok() {
                if promote_to_broadcast {
                    batch.state = MeltBatchState::Broadcast;
                }
                batch.last_retry_epoch_ts = now;
                self.write_melt_batch_and_commit(batch)?;
                self.update_batch_confirmations(batch, 0)?;
                report.batches_retried += 1;
            }
        }
        Ok(())
    }

    fn reconcile_melt_batches(
        &self,
        guard: &mut EngineMutable,
        state: &mut StoredFederationState,
        report: &mut L1SyncReport,
    ) -> FedResult<()> {
        let now = state.epoch_timestamp;
        let std_confs = self.config.l1_policy.standard_confirmations;

        for mut batch in self.storage.list_melt_batches()? {
            match batch.state {
                MeltBatchState::Confirmed | MeltBatchState::Refunded => continue,
                MeltBatchState::Broadcasting => {
                    // C5 WAL reconciliation after a crash or transient RPC failure during submit_tx:
                    match self.rpc.get_tx(&batch.l1_txid)? {
                        Some(info)
                            if info.status == "confirmed" && info.confirmations >= std_confs =>
                        {
                            self.finalize_confirmed_batch(state, &mut batch, info.confirmations)?;
                            report.batches_confirmed += 1;
                        }
                        Some(info) => {
                            batch.state = MeltBatchState::Broadcast;
                            self.write_melt_batch_and_commit(&batch)?;
                            self.update_batch_confirmations(&batch, info.confirmations)?;
                        }
                        None => {
                            self.handle_missing_batch_tx(guard, state, &mut batch, true, report)?;
                        }
                    }
                }
                MeltBatchState::Broadcast => {
                    // C5 WAL reconciliation for any interrupted FSS-RBF `bump_tx`:
                    if let Some(pending_txid) = batch.pending_rbf_txid {
                        if self.rpc.get_tx(&pending_txid)?.is_some() {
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
                            clear_pending_rbf(&mut batch);
                            let wtx = self.storage.begin_write()?;
                            FedStorage::write_melt_batch_in_wtx(&wtx, &batch)?;
                            for qid in &batch.quote_ids {
                                if let Some(mut m) = FedStorage::load_melt_in_wtx(&wtx, qid)? {
                                    m.l1_txid = Some(batch.l1_txid);
                                    m.rbf_count = batch.rbf_count;
                                    FedStorage::write_melt_in_wtx(&wtx, &m)?;
                                }
                            }
                            commit_wtx(wtx)?;
                        } else {
                            clear_pending_rbf(&mut batch);
                            self.write_melt_batch_and_commit(&batch)?;
                        }
                    }

                    match self.rpc.get_tx(&batch.l1_txid)? {
                        Some(info)
                            if info.status == "confirmed" && info.confirmations >= std_confs =>
                        {
                            self.finalize_confirmed_batch(state, &mut batch, info.confirmations)?;
                            report.batches_confirmed += 1;
                        }
                        Some(info) => {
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
                                    guard, state, &mut batch, true,
                                )?;
                                report.batches_invalidating += 1;
                            } else if info.status == "mempool"
                                && now.saturating_sub(batch.last_retry_epoch_ts)
                                    >= self.config.rbf_retry_interval_secs
                                && has_shrinkable_change
                            {
                                if self.try_rbf_bump_batch(guard, &mut batch, now).is_ok() {
                                    report.batches_rbf_bumped += 1;
                                }
                            } else {
                                self.update_batch_confirmations(&batch, info.confirmations)?;
                            }
                        }
                        None => {
                            self.handle_missing_batch_tx(guard, state, &mut batch, false, report)?;
                        }
                    }
                }
                MeltBatchState::Invalidating => {
                    // First check if the original melt tx won the race and confirmed on L1!
                    if let Some(orig_info) = self.rpc.get_tx(&batch.l1_txid)? {
                        if orig_info.status == "confirmed" && orig_info.confirmations >= std_confs {
                            self.finalize_confirmed_batch(
                                state,
                                &mut batch,
                                orig_info.confirmations,
                            )?;
                            report.batches_confirmed += 1;
                            continue;
                        }
                        if orig_info.status == "confirmed" {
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
                                self.finalize_refunded_batch(state, &mut batch)?;
                                report.batches_refunded += 1;
                            }
                            None => {
                                if let Some(raw) = &batch.invalidation_raw_tx_bytes {
                                    if let Ok(inv_tx) = Transaction::from_bytes(raw) {
                                        let _ = self.rpc.submit_tx(&inv_tx, true);
                                    }
                                }
                            }
                            Some(_) => {}
                        }
                    }
                }
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // 2. Distributed Lock-Free Vault Sync & Guardian Observation Collectors
    // -----------------------------------------------------------------------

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
        let active_reservations = self.active_utxo_reservations()?;

        let (synced_utxos, new_outpoints, cold_balance, hot_balance, confirmed_by_addr) =
            Self::build_synced_utxo_records(
                &guard,
                l1_utxos,
                &active_reservations,
                Some(tip_height),
            );

        let mut deposit_updates = Vec::new();
        for mut q in self.storage.list_all_deposits()? {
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
        commit_wtx(wtx)?;
        Ok((cold_balance, hot_balance))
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
        let local_id = self.require_local_guardian_id()?;
        let state = self.load_state()?;
        let now = state.epoch_timestamp;

        let mut deposits = self.storage.list_all_deposits()?;
        deposits.sort_by(|a, b| a.quote_id.cmp(&b.quote_id));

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

        let coinbase_maturity = self.rpc.info()?.coinbase_maturity;
        let ds_txids: BTreeSet<String> = self
            .rpc
            .dsproofs()?
            .into_iter()
            .map(|d| d.original_txid)
            .collect();
        let fed_txids = self.federation_originated_txids(true)?;

        let mut out = Vec::new();
        let mut progress_updates: Vec<(String, Hash32, u64)> = Vec::new();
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

                let scan = self.scan_quote_deposit_candidates(
                    q,
                    &addr_hex,
                    history,
                    now,
                    state.fast_confirmations_paused,
                    coinbase_maturity,
                    &fed_txids,
                    &ds_txids,
                    true,
                    None,
                )?;

                let is_progress_eligible = update_progress
                    && matches!(
                        q.state,
                        MintQuoteState::Unpaid
                            | MintQuoteState::SeenMempool
                            | MintQuoteState::Expired
                    );

                if let Some((l1_txid, _)) = scan.ready_primary_txid {
                    let confs = scan.ready_min_confs.unwrap_or(scan.needed);
                    if is_progress_eligible
                        && (q.state == MintQuoteState::Unpaid
                            || q.confirmations != confs
                            || q.l1_txid != Some(l1_txid))
                    {
                        progress_updates.push((q.quote_id.clone(), l1_txid, confs));
                    }
                    let max_confirmable = self.max_confirmable_deposit_grains();
                    if scan.ready_amount > max_confirmable && !scan.ready_outpoints.is_empty() {
                        if update_progress {
                            eprintln!(
                                "[scruple-mint] warning: observed deposit on quote {} ({} grains) exceeds auto-split cap ({max_confirmable} grains = {MAX_DEPOSIT_SPLIT_CHUNKS} x max_mint_grains); skipping observation",
                                q.quote_id, scan.ready_amount
                            );
                        }
                    } else if out.len() < max_obs_effective
                        && scan.ready_amount >= self.config.limits.min_mint_grains
                        && scan.ready_amount <= max_confirmable
                        && !scan.ready_outpoints.is_empty()
                    {
                        let mut obs = DepositObservation {
                            federation_id: self.federation_id,
                            quote_id: q.quote_id.clone(),
                            l1_txid,
                            confirmed_grains: scan.ready_amount,
                            confirmations: confs,
                            credited_outpoints: scan.ready_outpoints,
                            guardian_id: local_id,
                            sig: Vec::new(),
                        };
                        obs.sig = self.quorum.sign_local_digest(&obs.digest())?.signature;
                        out.push(obs);
                    }
                } else if is_progress_eligible {
                    if let Some((l1_txid, _, confs)) = scan.best_pending_confirmed {
                        if q.state == MintQuoteState::Unpaid
                            || q.confirmations != confs
                            || q.l1_txid != Some(l1_txid)
                        {
                            progress_updates.push((q.quote_id.clone(), l1_txid, confs));
                        }
                    } else if let Some((l1_txid, _, _)) = scan.best_mempool {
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
            commit_wtx(wtx)?;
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
        let local_id = self.require_local_guardian_id()?;
        let ds_txids: BTreeSet<String> = self
            .rpc
            .dsproofs()
            .unwrap_or_default()
            .into_iter()
            .map(|d| d.original_txid)
            .collect();
        let mut out = Vec::new();
        for q in self.storage.list_all_deposits()? {
            if q.state != MintQuoteState::Issued
                || !q.used_fast_confirmations
                || q.fast_reorg_absorbed
            {
                continue;
            }
            for txid in quote_credited_txids(&q) {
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
        let local_id = self.require_local_guardian_id()?;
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

    // -----------------------------------------------------------------------
    // 3. Unified Deposit Candidate Scanner & Batched RPC Helpers
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn scan_quote_deposit_candidates(
        &self,
        q: &StoredDepositQuote,
        addr_hex: &str,
        history: &[AddressHistoryEntry],
        now: u64,
        fast_confirmations_paused: bool,
        coinbase_maturity: u64,
        fed_txids: &BTreeSet<Hash32>,
        ds_txids: &BTreeSet<String>,
        skip_ds_txids: bool,
        newly_claimed_outpoints: Option<&BTreeSet<(Hash32, u32)>>,
    ) -> FedResult<QuoteDepositScan> {
        let std_confs = self.config.l1_policy.standard_confirmations;
        // H3: Enforce standard_confirmations for expired quotes, Paid/Issued top-ups, or paused fast confs.
        let base_needed = if matches!(
            q.state,
            MintQuoteState::Expired | MintQuoteState::Paid | MintQuoteState::Issued
        ) || now > q.expiry_unix
            || fast_confirmations_paused
        {
            std_confs
        } else {
            q.required_confirmations
        };

        let mut candidate_entries: Vec<(Hash32, u64, u64, bool, bool, Vec<u32>)> = Vec::new();
        let mut fast_candidate_sum: u64 = 0;

        for entry in history {
            let has_ds = ds_txids.contains(&entry.txid);
            if skip_ds_txids && has_ds {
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
                if newly_claimed_outpoints.is_some_and(|s| s.contains(&(txid, o.out_index)))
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
            let base_entry_needed = if entry.coinbase && coinbase_maturity > 0 {
                base_needed.max(coinbase_maturity)
            } else {
                base_needed
            };
            if entry.confirmations >= base_entry_needed {
                fast_candidate_sum = fast_candidate_sum.saturating_add(received);
            }
            candidate_entries.push((
                txid,
                received,
                entry.confirmations,
                entry.coinbase,
                has_ds,
                out_indices,
            ));
        }

        // H3: Enforce standard_confirmations whenever the actual deposited amount exceeds
        // `fast_mint_max_grains` (prevents bypassing fast-mint cap via overpaid small quotes!).
        let needed = if fast_candidate_sum > self.config.l1_policy.fast_mint_max_grains {
            std_confs
        } else {
            base_needed
        };

        let mut ready_amount: u64 = 0;
        let mut ready_min_confs: Option<u64> = None;
        let mut ready_primary_txid: Option<(Hash32, u64)> = None;
        let mut ready_outpoints: Vec<(Hash32, u32)> = Vec::new();
        let mut ready_txids: Vec<Hash32> = Vec::new();
        let mut best_pending_confirmed: Option<(Hash32, u64, u64)> = None;
        let mut best_mempool: Option<(Hash32, u64, bool)> = None;

        for (txid, received, confs, is_coinbase, has_ds, out_indices) in candidate_entries {
            let entry_needed = if is_coinbase && coinbase_maturity > 0 {
                needed.max(coinbase_maturity)
            } else {
                needed
            };
            if confs >= entry_needed {
                ready_amount = ready_amount.saturating_add(received);
                ready_min_confs = Some(ready_min_confs.map(|c| c.min(confs)).unwrap_or(confs));
                // Deterministic tie-breaker (confs desc, txid asc) so all guardians agree
                // even when multiple deposits confirm in the same L1 block.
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

        Ok(QuoteDepositScan {
            needed,
            ready_amount,
            ready_min_confs,
            ready_primary_txid,
            ready_outpoints,
            ready_txids,
            best_pending_confirmed,
            best_mempool,
        })
    }

    /// Fetch live UTXOs in bounded batches (`UTXOS_BATCH_CHUNK` addresses per L1 RPC) so a large
    /// 30-day monitored address set never produces an oversized single RPC payload.
    pub(super) fn fetch_batched_utxos(
        &self,
        addr_hashes: &[Hash32],
    ) -> FedResult<Vec<SpendableUtxo>> {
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
    pub(super) fn fetch_batched_address_history(
        &self,
        addr_hashes: &[Hash32],
        include_mempool: bool,
    ) -> FedResult<BTreeMap<String, Vec<AddressHistoryEntry>>> {
        let mut by_addr: BTreeMap<String, Vec<AddressHistoryEntry>> = BTreeMap::new();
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
                    let target_addrs: Vec<String> = {
                        let mut uniq: BTreeSet<&str> = BTreeSet::new();
                        for o in &entry.wallet_outputs {
                            if chunk_hex.contains(o.addr_hash.as_str()) {
                                uniq.insert(o.addr_hash.as_str());
                            }
                        }
                        uniq.into_iter().map(str::to_string).collect()
                    };
                    if let Some((last, rest)) = target_addrs.split_last() {
                        for addr in rest {
                            by_addr.entry(addr.clone()).or_default().push(entry.clone());
                        }
                        by_addr.entry(last.clone()).or_default().push(entry);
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

    /// Load all supplemental quotes created by a `ConfirmDeposit` for `(quote_id, credited_outpoints)`
    /// in deterministic chunk index order (`0, 1, ...`).
    pub(super) fn load_confirm_deposit_supplementals(
        &self,
        quote_id: &str,
        credited_outpoints: &[(Hash32, u32)],
    ) -> FedResult<Vec<StoredDepositQuote>> {
        load_confirm_deposit_supplementals_with(quote_id, credited_outpoints, |id| {
            self.storage.load_deposit(id)
        })
    }

    /// Write-transaction variant of [`Self::load_confirm_deposit_supplementals`].
    pub(super) fn load_confirm_deposit_supplementals_in_wtx(
        wtx: &redb::WriteTransaction,
        quote_id: &str,
        credited_outpoints: &[(Hash32, u32)],
    ) -> FedResult<Vec<StoredDepositQuote>> {
        load_confirm_deposit_supplementals_with(quote_id, credited_outpoints, |id| {
            FedStorage::load_deposit_in_wtx(wtx, id)
        })
    }
}

fn load_confirm_deposit_supplementals_with<F>(
    quote_id: &str,
    credited_outpoints: &[(Hash32, u32)],
    mut load_one: F,
) -> FedResult<Vec<StoredDepositQuote>>
where
    F: FnMut(&str) -> FedResult<Option<StoredDepositQuote>>,
{
    let mut out = Vec::new();
    for idx in 0..MAX_DEPOSIT_SPLIT_CHUNKS {
        let sup_id = derive_supplemental_quote_id_indexed(quote_id, credited_outpoints, idx);
        match load_one(&sup_id)? {
            Some(sup) => out.push(sup),
            None => break,
        }
    }
    Ok(out)
}

pub(super) fn quote_credited_txids(q: &StoredDepositQuote) -> Vec<Hash32> {
    let mut txids = q.credited_l1_txids.clone();
    if let Some(primary) = q.l1_txid {
        if !txids.contains(&primary) {
            txids.push(primary);
        }
    }
    txids
}

pub(super) fn is_supplemental_quote_id(quote_id: &str) -> bool {
    quote_id.contains("_ext_")
}

/// Deterministically derive the child `PAID` quote ID for an additional confirmed deposit
/// arriving to an already-`ISSUED` (or cap-full `PAID`) quote's address (#4).
pub(super) fn derive_supplemental_quote_id(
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
pub(super) fn derive_supplemental_quote_id_indexed(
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
pub(super) fn split_deposit_amount(
    total: u64,
    min_mint_grains: u64,
    max_mint_grains: u64,
) -> Vec<u64> {
    if total == 0 || max_mint_grains == 0 || total <= max_mint_grains {
        return vec![total];
    }
    let k = total.div_ceil(max_mint_grains);
    let rem = total % max_mint_grains;
    if rem > 0
        && rem < min_mint_grains
        && (k as u128).saturating_mul(min_mint_grains as u128) <= total as u128
    {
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
pub(super) fn plan_confirm_deposit_chunks(
    parent_quote_id: &str,
    parent_state: MintQuoteState,
    parent_credited_grains: u64,
    confirmed_grains: u64,
    credited_outpoints: &[(Hash32, u32)],
    min_mint_grains: u64,
    max_mint_grains: u64,
) -> (Option<u64>, Vec<(String, u64)>) {
    let chunks = split_deposit_amount(confirmed_grains, min_mint_grains, max_mint_grains);
    let map_sups = |slice: &[u64]| -> Vec<(String, u64)> {
        slice
            .iter()
            .enumerate()
            .map(|(idx, &amt)| {
                (
                    derive_supplemental_quote_id_indexed(parent_quote_id, credited_outpoints, idx),
                    amt,
                )
            })
            .collect()
    };
    match parent_state {
        MintQuoteState::Unpaid | MintQuoteState::SeenMempool | MintQuoteState::Expired => {
            (Some(chunks[0]), map_sups(&chunks[1..]))
        }
        MintQuoteState::Paid
            if parent_credited_grains
                .checked_add(confirmed_grains)
                .is_some_and(|tot| tot <= max_mint_grains) =>
        {
            (Some(parent_credited_grains + confirmed_grains), Vec::new())
        }
        _ => (None, map_sups(&chunks)),
    }
}
