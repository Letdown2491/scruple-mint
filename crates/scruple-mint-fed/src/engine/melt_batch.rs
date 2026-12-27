//! Melt batch assembly, Hot Pool UTXO selection, RBF bumping, anti-zombie invalidation sweeps,
//! partial SQIsign signing & assembly, Cold-to-Hot refill export, and Hot-to-Cold surplus sweeps.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::MutexGuard;

use scruple_cash_core::{
    compute_commitment, GuardianSignature, Hash32, MeltSpeed, MeltState,
    ADDR_VERSION_MULTISIG_SQISIGN_L1, BEARER_LOCK_HASH, DUST_FLOOR, MAX_L1_TX_SIZE,
    MIN_RELAY_FEE_PER_BYTE,
};

use crate::bft::StarkVerifier;
use crate::distributed::{BftAction, MeltPartialSig, TxConfirmObservation};
use crate::error::{FedError, FedResult};
use crate::l1_tx::{
    MultisigDescriptor, OutPoint, Output, PartialInput, Transaction, Utxo, MAX_TX_IO,
};
use crate::rpc_client::{ScrupleL1Rpc, SpendableUtxo};
use crate::storage::{
    FedStorage, MeltBatchState, StoredFederationState, StoredMeltBatch, StoredMeltRecord,
    StoredVaultTransfer, VaultTransferKind, VaultTransferState,
};
use crate::vault::{
    compute_melt_batch_fee, distinct_partial_input_addr_count, exact_signed_multisig_tx_bytes,
    export_cold_to_hot_refill, min_relay_fee_for_tx_bytes, multisig_auth_entry_bytes,
    ApprovedMeltPayout, ColdRefillExport, ConservationInputs, GuardianPartialSigs,
    MeltBatchSizeEstimator, VaultTier, VaultUtxoRecord, MAX_MELTS_PER_BATCH,
    MAX_OUTPUT_ENCODED_LEN,
};

use super::{
    commit_wtx, is_active_batch_state, vault_tier_balances, write_indexed_hints_in_wtx,
    EngineMutable, FederationEngine, MeltBatchReport,
};

pub(super) struct SelectedMeltBatch {
    pub(super) batch_melts: Vec<StoredMeltRecord>,
    pub(super) selected_inputs: Vec<VaultUtxoRecord>,
    pub(super) selected_sum: u64,
    pub(super) total_payout: u64,
    pub(super) required_fee: u64,
}

pub(super) struct ValidatedBatchMelts {
    pub(super) approved: Vec<ApprovedMeltPayout>,
    pub(super) expected_payouts: BTreeMap<(u8, Hash32, u64), usize>,
    pub(super) total_payout: u64,
    pub(super) total_fee_reserve: u64,
}

pub(super) struct ValidatedBatchInputs {
    pub(super) total_in: u64,
    pub(super) spent_utxos: Vec<Utxo>,
    pub(super) key_indices: Vec<u32>,
}

impl<R: ScrupleL1Rpc, V: StarkVerifier> FederationEngine<R, V> {
    // -----------------------------------------------------------------------
    // 1. Single-Host Melt Batching, Refill Export, & Active Queries
    // -----------------------------------------------------------------------

    /// Return all active in-flight melt batches (`Broadcasting | Broadcast | Invalidating`) in
    /// `O(active)` time directly from `VAULT_UTXOS_TABLE` (avoiding `O(E)` `BFT_LOG_TABLE` scans).
    pub fn list_active_melt_batches(&self) -> FedResult<Vec<StoredMeltBatch>> {
        Ok(self
            .storage
            .list_melt_batches()?
            .into_iter()
            .filter(|b| is_active_batch_state(b.state))
            .collect())
    }

    /// Returns `true` when at least one `Pending` melt with `MeltSpeed::Immediate` is queued
    /// without an assigned batch (so distributed background sync can dispatch it immediately).
    pub fn has_pending_immediate_melt(&self) -> FedResult<bool> {
        Ok(self.storage.list_all_melts()?.into_iter().any(|m| {
            m.state == MeltState::Pending && m.batch_id.is_none() && m.speed == MeltSpeed::Immediate
        }))
    }

    /// Shared queued-melt + Hot Pool UTXO selection used by both `has_due_melt_work` and
    /// `build_melt_batch_proposal_action` so readiness gating and proposal assembly never drift.
    fn select_queued_melt_batch(&self) -> FedResult<Option<SelectedMeltBatch>> {
        let mut queued: Vec<StoredMeltRecord> = self
            .storage
            .list_all_melts()?
            .into_iter()
            .filter(|m| {
                matches!(m.state, MeltState::Pending | MeltState::AwaitingRefill)
                    && m.batch_id.is_none()
            })
            .collect();
        if queued.is_empty() {
            return Ok(None);
        }
        queued.sort_by(|a, b| a.quote_id.cmp(&b.quote_id));

        let all_utxos = self.storage.list_vault_utxos()?;
        let active_res = self.active_utxo_reservations()?;
        let deposit_addrs = self.storage.deposit_addr_hashes()?;
        let avail_hot_utxos =
            self.list_spendable_hot_utxos(&all_utxos, &active_res, &deposit_addrs, None)?;

        match self.select_melt_batch_inputs(queued, &avail_hot_utxos)? {
            Ok(sel) => Ok(Some(sel)),
            Err(_) => Ok(None),
        }
    }

    /// Returns `true` when the current distributed BFT leader has actionable melt-batch work ready
    /// to run right now without spinning on unfillable queues or already-broadcast sweeps:
    /// - Any active `Broadcasting | Broadcast` melt batch has exceeded `melt_timeout_secs` and
    ///   needs Phase-C anti-zombie timeout recovery; OR
    /// - Any active `Invalidating` melt batch has an `invalidation_txid` that is not yet observed
    ///   on the local L1 node (checked off `self.inner.lock()`) and needs anti-zombie sweep
    ///   signing/submission; OR
    /// - No batch is currently `Broadcasting`, `select_queued_melt_batch()` succeeds with
    ///   coverable Hot Pool UTXOs, and at least one selected melt is due (`MeltSpeed::Immediate`,
    ///   including previously `AwaitingRefill` immediate melts once liquidity returns, or
    ///   `epoch_timestamp - created_epoch_ts >= melt_batch_interval_secs`).
    ///
    /// Returns `Ok(false)` before genesis clock bootstrap (`epoch_timestamp == 0`) so `AdvanceClock`
    /// always bootstraps first.
    pub fn has_due_melt_work(&self, melt_batch_interval_secs: u64) -> FedResult<bool> {
        let (has_due_local, invalidating_txids) = {
            let _guard = self.inner.lock().unwrap();
            let state = self.load_state()?;
            let now_ts = state.epoch_timestamp;
            if now_ts == 0 {
                return Ok(false);
            }

            let active = self.list_active_melt_batches()?;
            let timeout_secs = self.config.l1_policy.melt_timeout_secs;
            if active.iter().any(|b| {
                matches!(
                    b.state,
                    MeltBatchState::Broadcasting | MeltBatchState::Broadcast
                ) && now_ts.saturating_sub(b.broadcast_epoch_ts) >= timeout_secs
            }) {
                return Ok(true);
            }

            let invalidating_txids: Vec<Hash32> = active
                .iter()
                .filter(|b| b.state == MeltBatchState::Invalidating)
                .filter_map(|b| b.invalidation_txid)
                .collect();

            let has_broadcasting = active
                .iter()
                .any(|b| b.state == MeltBatchState::Broadcasting);
            let has_due_batch = if has_broadcasting {
                false
            } else {
                self.select_queued_melt_batch()?.is_some_and(|sel| {
                    sel.batch_melts.iter().any(|m| {
                        m.speed == MeltSpeed::Immediate
                            || now_ts.saturating_sub(m.created_epoch_ts) >= melt_batch_interval_secs
                    })
                })
            };

            (has_due_batch, invalidating_txids)
        };

        if has_due_local {
            return Ok(true);
        }

        // Check off-lock whether any `Invalidating` anti-zombie sweep tx still needs L1 submission.
        for inv_txid in invalidating_txids {
            match self.rpc.get_tx(&inv_txid) {
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => return Ok(true),
            }
        }
        Ok(false)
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

    /// Assemble queued `PENDING` / `AWAITING_REFILL` melts (<= 63 payouts + 1 Hot Pool change),
    /// enforce `IsolatedHotSigner` policy & global conservation invariant, co-sign canonical
    /// `TxAuth::Multisig`, and broadcast via `submit_tx`.
    ///
    /// Nullifiers remain strictly in `PENDING_NULLIFIERS_TABLE` until `tick_l1_sync` observes
    /// `>= standard_confirmations`!
    pub fn tick_melt_batch(&self) -> FedResult<MeltBatchReport> {
        // #7: Query local L1 RPC for confirmed active melt batches OFF `self.inner.lock()`.
        let batches = self.storage.list_melt_batches()?;
        let confirmed_txids = self.snapshot_confirmed_batch_txids_from_batches(&batches);

        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let mut report = MeltBatchReport::default();

        let all_utxos = self.storage.list_vault_utxos()?;
        let transfers = self.storage.list_vault_transfers()?;
        let active_res = Self::active_utxo_reservations_from(&batches, &transfers, None);
        let (confirmed_cold_grains, confirmed_hot_grains) = vault_tier_balances(&all_utxos);
        let deposit_addrs = self.storage.deposit_addr_hashes()?;
        let avail_hot_utxos =
            self.list_spendable_hot_utxos(&all_utxos, &active_res, &deposit_addrs, None)?;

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
                guard,
                &mut state,
                &avail_hot_utxos,
                confirmed_hot_grains,
            )?;
            return Ok(report);
        }

        let sel = match self.select_melt_batch_inputs(queued, &avail_hot_utxos)? {
            Ok(sel) => sel,
            Err(batch_melts) => {
                // Insufficient Hot Pool liquidity: mark queued melts AWAITING_REFILL.
                let wtx = self.storage.begin_write()?;
                for mut m in batch_melts {
                    m.state = MeltState::AwaitingRefill;
                    FedStorage::write_melt_in_wtx(&wtx, &m)?;
                    report.melts_awaiting_refill += 1;
                }
                commit_wtx(wtx)?;
                return Ok(report);
            }
        };

        let mut approved = Vec::with_capacity(sel.batch_melts.len());
        let mut any_immediate = false;
        for m in &sel.batch_melts {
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

        // C2 + H1: Always return melt batch change to reserved Hot Payout Pool index 0.
        let change_addr = guard
            .vault_keys
            .derive_address(VaultTier::HotPayoutPool, 0)?;

        let inflight_mined_melt_liabilities_grains =
            self.inflight_mined_melt_liabilities_from(&batches, &all_utxos, &confirmed_txids)?;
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
            &sel.selected_inputs,
            &change_addr,
            vault_keys,
        ) {
            Ok(s) => s,
            Err(e) => {
                // Persist tripped circuit breaker state immediately on policy/conservation failure!
                let wtx = self.storage.begin_write()?;
                FedStorage::write_hot_signer_in_wtx(&wtx, hot_signer)?;
                commit_wtx(wtx)?;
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
        let input_derivation_indices: Vec<u32> = sel
            .selected_inputs
            .iter()
            .map(|u| u.derivation_index)
            .collect();
        let stored_batch = StoredMeltBatch {
            batch_id: batch_id.clone(),
            quote_ids: sel.batch_melts.iter().map(|m| m.quote_id.clone()).collect(),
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
        for mut u in sel.selected_inputs {
            u.reserved_by_batch = Some(batch_id.clone());
            FedStorage::write_vault_utxo_in_wtx(&wtx, &u)?;
        }
        for mut m in sel.batch_melts {
            m.state = MeltState::Broadcast;
            m.batch_id = Some(batch_id.clone());
            m.l1_txid = Some(signed.txid);
            m.confirmations = 0;
            FedStorage::write_melt_in_wtx(&wtx, &m)?;
            report.melts_broadcast += 1;
        }
        FedStorage::write_hot_signer_in_wtx(&wtx, hot_signer)?;
        FedStorage::write_fed_state(&wtx, &state)?;
        commit_wtx(wtx)?;

        // Release `self.inner.lock()` BEFORE network broadcast (WAL `Broadcasting` is already durable!).
        drop(guard);

        self.rpc.submit_tx(&signed.tx, any_immediate)?;

        // Re-acquire lock & reload before promoting `Broadcasting -> Broadcast` so a concurrent
        // `tick_l1_sync` that already observed confirmation/RBF/invalidation is never clobbered.
        {
            let _guard = self.inner.lock().unwrap();
            let wtx2 = self.storage.begin_write()?;
            if let Some(mut cur) = FedStorage::load_melt_batch_in_wtx(&wtx2, &batch_id)? {
                if cur.state == MeltBatchState::Broadcasting {
                    cur.state = MeltBatchState::Broadcast;
                    FedStorage::write_melt_batch_in_wtx(&wtx2, &cur)?;
                    commit_wtx(wtx2)?;
                }
            }
        }

        report.batch_id = Some(batch_id);
        report.l1_txid = Some(signed.txid);
        report.total_payout_grains = signed.total_payout_grains;
        report.fee_grains = signed.fee_grains;
        Ok(report)
    }

    /// Export an air-gapped Cold Reserve -> Hot Payout Pool refill transaction (`PartialTx` JSON +
    /// `xslms1:p:` QR code matching Scruple's `multisig_qr` workflow), durably reserving the
    /// selected Cold UTXOs in `VAULT_UTXOS_TABLE` so duplicate refill exports cannot collide (H7).
    pub fn export_cold_refill(&self, refill_amount_grains: u64) -> FedResult<ColdRefillExport> {
        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let utxos = self.storage.list_vault_utxos()?;
        // C2 + H1: Use reserved index 0 for internal Cold <-> Hot refill destinations.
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
        let reserved_set: BTreeSet<OutPoint> = reserved_outpoints.iter().copied().collect();
        let transfer = StoredVaultTransfer {
            transfer_id: transfer_id.clone(),
            kind: VaultTransferKind::ColdToHotRefill,
            state: VaultTransferState::PendingExport,
            l1_txid: Some(export.partial_tx.unsigned_tx().txid()),
            raw_tx_bytes: None,
            reserved_outpoints,
            amount_grains: export.refill_amount_grains,
            fee_grains: export.fee_grains,
            created_epoch_ts: state.epoch_timestamp,
            expiry_epoch_ts: state.epoch_timestamp.saturating_add(86_400),
        };

        let wtx = self.storage.begin_write()?;
        FedStorage::write_vault_transfer_in_wtx(&wtx, &transfer)?;
        for mut rec in utxos {
            if reserved_set.contains(&rec.outpoint) {
                rec.reserved_by_batch = Some(transfer_id.clone());
                FedStorage::write_vault_utxo_in_wtx(&wtx, &rec)?;
            }
        }
        FedStorage::write_fed_state(&wtx, &state)?;
        commit_wtx(wtx)?;

        Ok(export)
    }

    // -----------------------------------------------------------------------
    // 2. Distributed Melt Batch & Anti-Zombie Proposal Builders
    // -----------------------------------------------------------------------

    /// Construct a deterministic `BftAction::ProposeMeltBatch` from queued `Pending | AwaitingRefill`
    /// melts and unreserved mature Hot Pool UTXOs WITHOUT signing or mutating local storage.
    /// Returns `Ok(None)` if no melts are queued or Hot Pool liquidity is insufficient.
    pub fn build_melt_batch_proposal_action(&self) -> FedResult<Option<BftAction>> {
        let mut guard = self.inner.lock().unwrap();
        let state = self.load_state()?;

        let Some(sel) = self.select_queued_melt_batch()? else {
            return Ok(None);
        };

        // C2 + H1: Always return melt batch change to reserved Hot Payout Pool index 0.
        let change_addr = guard
            .vault_keys
            .derive_address(VaultTier::HotPayoutPool, 0)?;

        let mut outputs: Vec<Output> = sel
            .batch_melts
            .iter()
            .map(|m| {
                Output::new(
                    m.recipient_addr_version,
                    m.recipient_addr_hash,
                    m.payout_amount_grains,
                )
            })
            .collect();
        let min_needed = sel.total_payout.saturating_add(sel.required_fee);
        let raw_change = sel.selected_sum - min_needed;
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
        let fee_grains = sel.selected_sum - sel.total_payout - change_amount_grains;

        let mut inputs: Vec<PartialInput> = sel
            .selected_inputs
            .into_iter()
            .map(|u| PartialInput {
                outpoint: u.outpoint,
                utxo: u.utxo,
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
        let distinct_auth = distinct_partial_input_addr_count(&inputs);
        let exact_signed_bytes = exact_signed_multisig_tx_bytes(
            &unsigned_tx,
            distinct_auth,
            self.config.threshold,
            self.config.guardians.len() as u8,
        );
        let min_relay_fee = min_relay_fee_for_tx_bytes(exact_signed_bytes);
        if exact_signed_bytes > MAX_L1_TX_SIZE || fee_grains < min_relay_fee {
            return Err(FedError::PolicyViolation(format!(
                "proposed melt batch fails Scruple L1 relay bounds (size={exact_signed_bytes} B, fee={fee_grains} < min={min_relay_fee})"
            )));
        }
        let l1_txid = unsigned_tx.txid();
        let unsigned_tx_bytes = unsigned_tx.to_bytes();
        let batch_id = format!("mb_{:016x}", state.next_batch_seq);

        Ok(Some(BftAction::ProposeMeltBatch {
            batch_id,
            melt_quote_ids: sel.batch_melts.into_iter().map(|m| m.quote_id).collect(),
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

        let (extra_utxos, total_in, est_fee) = self.select_anti_zombie_extra_inputs(first_inp)?;
        if total_in < est_fee.saturating_add(DUST_FLOOR) {
            return Ok(None);
        }

        let mut inputs = Vec::with_capacity(1 + extra_utxos.len());
        inputs.push(first_inp.clone());
        for u in extra_utxos {
            inputs.push(PartialInput {
                outpoint: u.outpoint,
                utxo: u.utxo,
            });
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

    // -----------------------------------------------------------------------
    // 3. Distributed Partial Signing, Verification, & Assembly
    // -----------------------------------------------------------------------

    /// Independently verify a BFT-committed melt batch against THIS guardian's local `MELTS_TABLE`,
    /// `PENDING_NULLIFIERS_TABLE`, `IsolatedHotSigner` rate limits, bounded fee / mandatory Hot
    /// Pool change rules (H1), and fresh L1 global conservation invariant (H6), then produce a
    /// partial Hot Pool SQIsign signature using ONLY this guardian's single local Hot key
    /// (wrapped with an outer ML-DSA-65 authentication signature).
    pub fn sign_local_melt_batch(&self, batch_id: &str) -> FedResult<MeltPartialSig> {
        let local_id = self.require_local_guardian_id()?;

        // H6 + #7: Freshly sync local L1 UTXOs, compute conservation inputs, AND pre-fetch any
        // missing batch input outpoints OFF `self.inner.lock()`!
        let _ = self.sync_vault_utxos_from_l1();
        let conservation = self.compute_conservation_inputs_off_lock()?;
        let pre_batch = self
            .storage
            .load_melt_batch(batch_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
        let live_fallback = self.prefetch_missing_utxos_off_lock(&pre_batch.spent_inputs)?;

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

        let mut melts = self.validate_batch_melts_and_payouts(&batch.quote_ids, Some(batch_id))?;

        let change_hash = batch.change_descriptor.addr_hash()?;
        let mut saw_change = false;
        let mut total_out = 0u64;
        for out in &unsigned_tx.outputs {
            total_out = total_out
                .checked_add(out.amount)
                .ok_or_else(|| FedError::PolicyViolation("batch output overflow".into()))?;
            let key = (out.addr_version, out.addr_hash, out.amount);
            if let Some(cnt) = melts.expected_payouts.get_mut(&key) {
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
                && self.is_reserved_hot_index0(&guard, &out.addr_hash)?
            {
                saw_change = true;
                continue;
            }
            let err = self.trip_and_persist_hot_signer(
                &mut guard,
                format!(
                    "unauthorized output in melt batch {batch_id}: addr_hash={} amount={}",
                    hex::encode(out.addr_hash),
                    out.amount
                ),
            )?;
            return Err(err);
        }
        if melts.expected_payouts.values().any(|&c| c != 0) {
            return Err(FedError::PolicyViolation(format!(
                "melt batch {batch_id} missing approved payout outputs"
            )));
        }

        let validated_inputs = self.validate_melt_batch_inputs(
            &mut guard,
            &batch.spent_inputs,
            Some(batch_id),
            false,
            true,
            Some(&live_fallback),
        )?;

        // H1: Enforce bounded L1 miner fee and mandatory Hot Pool change return!
        // `enforce_relay_fee_floor = false` here so any pre-upgrade committed batch remains
        // unaffected; live `ProposeMeltBatch` strictly enforces the L1 relay fee floor.
        self.validate_melt_batch_fee_and_change(
            &unsigned_tx,
            &batch.spent_inputs,
            batch.quote_ids.len(),
            validated_inputs.total_in,
            total_out,
            melts.total_payout,
            melts.total_fee_reserve,
            batch.fee_grains,
            batch.change_amount_grains,
            saw_change,
            false,
        )?;

        // Enforce IsolatedHotSigner conservation invariant & rate limits (computed off-lock above).
        if let Err(e) = guard.hot_signer.check_melt_batch_policy(
            state.epoch_timestamp,
            conservation,
            &melts.approved,
            false,
        ) {
            if !guard.hot_signer.is_tripped() {
                let _ = self.trip_and_persist_hot_signer(&mut guard, e.to_string())?;
            }
            return Err(e);
        }

        self.sign_local_partial_hot_tx(
            &guard,
            local_id,
            batch_id,
            batch.l1_txid,
            &unsigned_tx,
            &validated_inputs.spent_utxos,
            &validated_inputs.key_indices,
        )
    }

    /// Independently verify a BFT-committed anti-zombie sweep (`batch.state == Invalidating`)
    /// and produce ONLY this guardian's 1 local Hot SQIsign partial signature over the
    /// self-spend transaction (`invalidation_raw_tx_bytes`).
    pub fn sign_local_anti_zombie_sweep(&self, batch_id: &str) -> FedResult<MeltPartialSig> {
        let local_id = self.require_local_guardian_id()?;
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

        let first_inp = self.validate_anti_zombie_structure(
            &guard,
            &batch,
            state.epoch_timestamp,
            &unsigned_tx.inputs,
            &unsigned_tx.outputs,
        )?;

        let active_res_other = self.active_utxo_reservations_excluding(Some(batch_id))?;
        let spent_utxos = self.resolve_anti_zombie_spent_utxos(
            first_inp,
            &unsigned_tx.inputs,
            Some((batch_id, &active_res_other)),
        )?;

        let mut key_indices = Vec::with_capacity(spent_utxos.len());
        for utxo in &spent_utxos {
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
            key_indices.push(derived.index);
        }

        self.sign_local_partial_hot_tx(
            &guard,
            local_id,
            batch_id,
            inv_txid,
            &unsigned_tx,
            &spent_utxos,
            &key_indices,
        )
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
        let (expected_txid, unsigned_tx, spent_utxos) =
            self.load_batch_tx_and_utxos(&batch, batch_id, is_anti_zombie)?;
        if partial.l1_txid != expected_txid {
            return Err(FedError::Quorum(if is_anti_zombie {
                "anti-zombie MeltPartialSig l1_txid mismatch".into()
            } else {
                "MeltPartialSig l1_txid mismatch".into()
            }));
        }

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
        self.verify_and_assemble_hot_tx(batch_id, partial_sigs, true)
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
        self.verify_and_assemble_hot_tx(batch_id, partial_sigs, false)
    }

    fn verify_and_assemble_hot_tx(
        &self,
        batch_id: &str,
        partial_sigs: &[MeltPartialSig],
        is_anti_zombie: bool,
    ) -> FedResult<(Hash32, Vec<u8>)> {
        let label = if is_anti_zombie {
            "anti-zombie partial_sigs"
        } else {
            "melt partial_sigs"
        };
        if partial_sigs.len() > self.quorum.guardians.len() {
            return Err(FedError::Quorum(format!(
                "{label} length {} exceeds guardian count {}",
                partial_sigs.len(),
                self.quorum.guardians.len()
            )));
        }
        let guard = self.inner.lock().unwrap();
        let mut batch = self
            .storage
            .load_melt_batch(batch_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
        if is_anti_zombie && batch.state != MeltBatchState::Invalidating {
            return Err(FedError::Conflict(format!(
                "melt batch {batch_id} is in state {:?}, expected Invalidating",
                batch.state
            )));
        }
        let (expected_txid, unsigned_tx, spent_utxos) =
            self.load_batch_tx_and_utxos(&batch, batch_id, is_anti_zombie)?;
        if unsigned_tx.txid() != expected_txid {
            return Err(FedError::PolicyViolation(if is_anti_zombie {
                "anti-zombie sweep txid mismatch during assembly".into()
            } else {
                "melt batch txid mismatch during assembly".into()
            }));
        }

        let mut seen_guardians = BTreeSet::new();
        let mut verified_partials: Vec<GuardianPartialSigs> = Vec::new();
        for ps in partial_sigs {
            if ps.federation_id != self.federation_id
                || ps.batch_id != batch_id
                || ps.l1_txid != expected_txid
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
            let fn_name = if is_anti_zombie {
                "verify_and_assemble_anti_zombie_sweep"
            } else {
                "verify_and_assemble_melt_batch"
            };
            return Err(FedError::Quorum(format!(
                "{fn_name}: only {} valid ML-DSA-authenticated partial sigs, need >= {}",
                verified_partials.len(),
                self.quorum.threshold
            )));
        }

        let signed_tx = guard.vault_keys.assemble_hot_tx_with_partial_sigs(
            &unsigned_tx,
            &spent_utxos,
            &verified_partials,
        )?;
        let txid = signed_tx.txid();
        if txid != expected_txid {
            return Err(FedError::PolicyViolation(if is_anti_zombie {
                "assembled anti-zombie sweep txid mismatch".into()
            } else {
                "assembled melt batch txid mismatch".into()
            }));
        }
        let raw_tx_bytes = signed_tx.to_bytes();
        if is_anti_zombie {
            batch.invalidation_raw_tx_bytes = Some(raw_tx_bytes.clone());
        } else {
            batch.raw_tx_bytes = raw_tx_bytes.clone();
        }

        self.write_melt_batch_and_commit(&batch)?;

        Ok((txid, raw_tx_bytes))
    }

    // -----------------------------------------------------------------------
    // 4. Shared Validation, Selection, & Signing Helpers (also used by bft.rs)
    // -----------------------------------------------------------------------

    fn select_melt_batch_inputs(
        &self,
        queued: Vec<StoredMeltRecord>,
        avail_hot_utxos: &[VaultUtxoRecord],
    ) -> FedResult<Result<SelectedMeltBatch, Vec<StoredMeltRecord>>> {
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

        if avail_hot_utxos.is_empty() {
            return Ok(Err(batch_melts));
        }

        let threshold = self.config.threshold;
        let guardians_total = self.config.guardians.len() as u8;
        let policy = &self.config.hot_signer_policy;
        let base_est = MeltBatchSizeEstimator::new(
            batch_melts.iter().map(|m| m.payout_amount_grains),
            threshold,
            guardians_total,
        );

        // Tier 1a: Best-fit single UTXO (1 input, 1 `TxAuth::Multisig` entry).
        // Choosing the smallest single UTXO covering `total_payout + required_fee` minimizes L1
        // transaction size and avoids unnecessarily locking large Hot Pool UTXOs.
        let mut best_single: Option<(u64, OutPoint, VaultUtxoRecord, u64)> = None;
        for u in avail_hot_utxos {
            let amt = u.utxo.output.amount;
            let est_bytes = base_est.est_signed_bytes_with(u);
            if est_bytes > MAX_L1_TX_SIZE {
                continue;
            }
            let req_fee = compute_melt_batch_fee(est_bytes, total_fee_reserve, policy);
            if amt >= total_payout.saturating_add(req_fee) {
                let better = match &best_single {
                    None => true,
                    Some((best_amt, best_op, _, _)) => (amt, u.outpoint) < (*best_amt, *best_op),
                };
                if better {
                    best_single = Some((amt, u.outpoint, u.clone(), req_fee));
                }
            }
        }
        if let Some((selected_sum, _, u, required_fee)) = best_single {
            return Ok(Ok(SelectedMeltBatch {
                batch_melts,
                selected_inputs: vec![u],
                selected_sum,
                total_payout,
                required_fee,
            }));
        }

        // Group UTXOs by `(addr_version, addr_hash)`: Scruple L1 deduplicates `TxAuth::Multisig`
        // per unique spent address, so extra UTXOs sharing an address (e.g., Hot Pool index 0
        // change outputs) add only ~5-8 B instead of a full ~1 KB multisig auth entry.
        let mut by_addr: BTreeMap<(u8, Hash32), Vec<VaultUtxoRecord>> = BTreeMap::new();
        for u in avail_hot_utxos {
            by_addr
                .entry((u.utxo.output.addr_version, u.utxo.output.addr_hash))
                .or_default()
                .push(u.clone());
        }
        struct AddrGroup {
            total_amount: u64,
            min_outpoint: OutPoint,
            utxos: Vec<VaultUtxoRecord>,
        }
        let mut groups: Vec<AddrGroup> = by_addr
            .into_values()
            .map(|mut utxos| {
                // Largest-first within each address group (deterministic tie-break by OutPoint).
                utxos.sort_by(|a, b| {
                    b.utxo
                        .output
                        .amount
                        .cmp(&a.utxo.output.amount)
                        .then_with(|| a.outpoint.cmp(&b.outpoint))
                });
                let total_amount = utxos
                    .iter()
                    .fold(0u64, |acc, u| acc.saturating_add(u.utxo.output.amount));
                let min_outpoint = utxos
                    .iter()
                    .map(|u| u.outpoint)
                    .min()
                    .expect("non-empty address group");
                AddrGroup {
                    total_amount,
                    min_outpoint,
                    utxos,
                }
            })
            .collect();

        // Tier 1b: Single address group (still only 1 `TxAuth::Multisig` entry).
        // Prefer the group needing the fewest inputs, then smallest total sum, then oldest outpoint.
        let mut best_group: Option<(usize, u64, OutPoint, Vec<VaultUtxoRecord>, u64)> = None;
        for g in &groups {
            if g.total_amount < total_payout {
                continue;
            }
            let mut est = base_est.clone();
            let mut chosen = Vec::new();
            let mut sum = 0u64;
            for u in &g.utxos {
                if chosen.len() >= MAX_TX_IO || est.est_signed_bytes_with(u) > MAX_L1_TX_SIZE {
                    break;
                }
                est.push(u);
                chosen.push(u.clone());
                sum = sum.saturating_add(u.utxo.output.amount);
                let req_fee =
                    compute_melt_batch_fee(est.est_signed_bytes(), total_fee_reserve, policy);
                if sum >= total_payout.saturating_add(req_fee) {
                    let key = (chosen.len(), sum, g.min_outpoint);
                    let better = match &best_group {
                        None => true,
                        Some((blen, bsum, bop, _, _)) => key < (*blen, *bsum, *bop),
                    };
                    if better {
                        best_group = Some((chosen.len(), sum, g.min_outpoint, chosen, req_fee));
                    }
                    break;
                }
            }
        }
        if let Some((_, selected_sum, _, selected_inputs, required_fee)) = best_group {
            return Ok(Ok(SelectedMeltBatch {
                batch_melts,
                selected_inputs,
                selected_sum,
                total_payout,
                required_fee,
            }));
        }

        // Tier 2: Multi-address fallback — spend largest-value address groups first so we
        // minimize distinct `TxAuth::Multisig` entries and stay well within `MAX_L1_TX_SIZE`.
        groups.sort_by(|a, b| {
            b.total_amount
                .cmp(&a.total_amount)
                .then_with(|| a.min_outpoint.cmp(&b.min_outpoint))
        });

        let auth_min_relay =
            min_relay_fee_for_tx_bytes(multisig_auth_entry_bytes(threshold, guardians_total));
        let mut est = base_est;
        let mut selected_inputs = Vec::new();
        let mut selected_sum = 0u64;
        for g in groups {
            // Skip any hypothetical sub-fee dust group that cannot cover its own auth entry fee.
            if g.total_amount <= auth_min_relay {
                continue;
            }
            for u in g.utxos {
                if selected_inputs.len() >= MAX_TX_IO
                    || est.est_signed_bytes_with(&u) > MAX_L1_TX_SIZE
                {
                    return Ok(Err(batch_melts));
                }
                est.push(&u);
                selected_sum = selected_sum.saturating_add(u.utxo.output.amount);
                selected_inputs.push(u);
                let req_fee =
                    compute_melt_batch_fee(est.est_signed_bytes(), total_fee_reserve, policy);
                if selected_sum >= total_payout.saturating_add(req_fee) {
                    return Ok(Ok(SelectedMeltBatch {
                        batch_melts,
                        selected_inputs,
                        selected_sum,
                        total_payout,
                        required_fee: req_fee,
                    }));
                }
            }
        }

        Ok(Err(batch_melts))
    }

    fn select_anti_zombie_extra_inputs(
        &self,
        first_inp: &PartialInput,
    ) -> FedResult<(Vec<VaultUtxoRecord>, u64, u64)> {
        let min_fee = self.config.hot_signer_policy.min_tx_fee_grains;
        let mut extra_utxos = Vec::new();
        let mut total_in = first_inp.utxo.output.amount;
        let mut est_fee = self.estimate_multisig_fee(1, 1).max(min_fee);

        if total_in < est_fee.saturating_add(DUST_FLOOR) {
            let all_utxos = self.storage.list_vault_utxos()?;
            let active_res = self.active_utxo_reservations()?;
            let deposit_addrs = self.storage.deposit_addr_hashes()?;
            let mut extras = self.list_spendable_hot_utxos(
                &all_utxos,
                &active_res,
                &deposit_addrs,
                Some(first_inp.outpoint),
            )?;
            // Prefer largest extra Hot Pool UTXOs first so an anti-zombie sweep rarely needs more
            // than 1 extra input even when the Hot Pool contains older dust UTXOs.
            extras.sort_by(|a, b| {
                b.utxo
                    .output
                    .amount
                    .cmp(&a.utxo.output.amount)
                    .then_with(|| a.outpoint.cmp(&b.outpoint))
            });
            for u in extras {
                if 1 + extra_utxos.len() >= MAX_TX_IO {
                    break;
                }
                total_in = total_in.saturating_add(u.utxo.output.amount);
                extra_utxos.push(u);
                est_fee = self
                    .estimate_multisig_fee(1 + extra_utxos.len(), 1)
                    .max(min_fee);
                if total_in >= est_fee.saturating_add(DUST_FLOOR) {
                    break;
                }
            }
        }
        Ok((extra_utxos, total_in, est_fee))
    }

    /// Pre-fetch live L1 UTXOs OFF `self.inner.lock()` for any proposed melt batch input OutPoints
    /// absent from local `VAULT_UTXOS_TABLE` (only for tracked vault `addr_hash`es to prevent DoS).
    pub(super) fn prefetch_missing_utxos_off_lock(
        &self,
        inputs: &[PartialInput],
    ) -> FedResult<BTreeMap<OutPoint, SpendableUtxo>> {
        let local_ops: BTreeSet<OutPoint> = self
            .storage
            .list_vault_utxos()?
            .into_iter()
            .map(|u| u.outpoint)
            .collect();
        let missing_hashes: Vec<Hash32> = {
            let guard = self.inner.lock().unwrap();
            inputs
                .iter()
                .filter(|inp| !local_ops.contains(&inp.outpoint))
                .filter_map(|inp| {
                    guard
                        .vault_keys
                        .lookup_by_hash(&inp.utxo.output.addr_hash)
                        .map(|d| d.addr_hash)
                })
                .collect::<BTreeSet<Hash32>>()
                .into_iter()
                .collect()
        };
        if missing_hashes.is_empty() {
            return Ok(BTreeMap::new());
        }
        let fetched = self.fetch_batched_utxos(&missing_hashes)?;
        Ok(fetched.into_iter().map(|u| (u.outpoint, u)).collect())
    }

    /// Validate melt quotes included in a batch (used by BOTH `sign_local_melt_batch` with
    /// `expected_batch_id = Some(batch_id)` and `validate_bft_action::ProposeMeltBatch` with
    /// `expected_batch_id = None`).
    pub(super) fn validate_batch_melts_and_payouts(
        &self,
        quote_ids: &[String],
        expected_batch_id: Option<&str>,
    ) -> FedResult<ValidatedBatchMelts> {
        let mut seen_qids = BTreeSet::new();
        let mut approved = Vec::with_capacity(quote_ids.len());
        let mut expected_payouts: BTreeMap<(u8, Hash32, u64), usize> = BTreeMap::new();
        let mut total_payout = 0u64;
        let mut total_fee_reserve = 0u64;

        for qid in quote_ids {
            if expected_batch_id.is_none() && !seen_qids.insert(qid.as_str()) {
                return Err(FedError::InvalidRequest(
                    "duplicate quote_id in ProposeMeltBatch".into(),
                ));
            }
            let m = self.storage.load_melt(qid)?.ok_or_else(|| {
                if expected_batch_id.is_some() {
                    FedError::PolicyViolation(format!("unknown melt quote {qid}"))
                } else {
                    FedError::NotFound(format!("melt quote {qid}"))
                }
            })?;
            if let Some(batch_id) = expected_batch_id {
                if m.batch_id.as_deref() != Some(batch_id) {
                    return Err(FedError::PolicyViolation(format!(
                        "melt {qid} is not assigned to batch {batch_id}"
                    )));
                }
            } else if !matches!(m.state, MeltState::Pending | MeltState::AwaitingRefill)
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
                .ok_or_else(|| FedError::PolicyViolation("batch payout overflow".into()))?;
            total_fee_reserve = total_fee_reserve
                .checked_add(m.fee_reserve_grains)
                .ok_or_else(|| FedError::PolicyViolation("batch fee reserve overflow".into()))?;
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

        Ok(ValidatedBatchMelts {
            approved,
            expected_payouts,
            total_payout,
            total_fee_reserve,
        })
    }

    /// H1 + C3D shared input validator for BOTH `sign_local_melt_batch` and
    /// `validate_bft_action::ProposeMeltBatch` (zero L1 RPC calls under lock when
    /// `live_fallback` is pre-fetched off-lock!).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn validate_melt_batch_inputs(
        &self,
        guard: &mut EngineMutable,
        inputs: &[PartialInput],
        allowed_owner_batch: Option<&str>,
        is_replay: bool,
        trip_on_non_hot: bool,
        live_fallback: Option<&BTreeMap<OutPoint, SpendableUtxo>>,
    ) -> FedResult<ValidatedBatchInputs> {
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
        let deposit_addrs = if !is_replay && allowed_owner_batch.is_none() {
            self.storage.deposit_addr_hashes()?
        } else {
            BTreeSet::new()
        };

        let mut seen_outpoints = BTreeSet::new();
        let mut spent_utxos = Vec::with_capacity(inputs.len());
        let mut key_indices = Vec::with_capacity(inputs.len());
        let mut total_in = 0u64;

        for inp in inputs {
            if !seen_outpoints.insert(inp.outpoint) {
                return Err(FedError::PolicyViolation(
                    "melt batch contains duplicate input OutPoint".into(),
                ));
            }
            let derived = guard
                .vault_keys
                .lookup_by_hash(&inp.utxo.output.addr_hash)
                .ok_or_else(|| {
                    FedError::PolicyViolation("melt batch input address unknown to vault".into())
                })?;
            if derived.tier != VaultTier::HotPayoutPool {
                if trip_on_non_hot {
                    let err = self.trip_and_persist_hot_signer(
                        guard,
                        format!(
                            "melt batch {} attempts to spend non-Hot-Pool input",
                            allowed_owner_batch.unwrap_or("<proposed>")
                        ),
                    )?;
                    return Err(err);
                }
                return Err(FedError::PolicyViolation(
                    "ProposeMeltBatch input is not in Hot Payout Pool".into(),
                ));
            }
            if !is_replay {
                if allowed_owner_batch.is_none()
                    && self.is_uncredited_deposit_outpoint(
                        &deposit_addrs,
                        derived.index,
                        &inp.utxo.output.addr_hash,
                        &inp.utxo.txid,
                        inp.outpoint.out_index,
                    )?
                {
                    return Err(FedError::PolicyViolation(
                        "ProposeMeltBatch cannot spend uncredited user deposit UTXO".into(),
                    ));
                }
                if let Some(owner) = active_reservations.get(&inp.outpoint) {
                    if allowed_owner_batch != Some(owner.as_str()) {
                        return Err(FedError::PolicyViolation(format!(
                            "melt batch input OutPoint is already reserved by active batch {owner}"
                        )));
                    }
                }
                if let Some(rec) = local_utxos.get(&inp.outpoint) {
                    let owner_conflict = match allowed_owner_batch {
                        Some(bid) => rec.reserved_by_batch.as_deref().is_some_and(|o| o != bid),
                        None => rec.reserved_by_batch.is_some(),
                    };
                    if rec.tier != VaultTier::HotPayoutPool
                        || !rec.mature
                        || owner_conflict
                        || rec.utxo.output.amount != inp.utxo.output.amount
                        || rec.utxo.output.addr_hash != inp.utxo.output.addr_hash
                        || rec.utxo.output.addr_version != inp.utxo.output.addr_version
                    {
                        return Err(FedError::PolicyViolation(
                            "melt batch input UTXO mismatch, immature, or reserved by another batch".into(),
                        ));
                    }
                } else {
                    let live_ok = live_fallback
                        .and_then(|m| m.get(&inp.outpoint))
                        .is_some_and(|u| {
                            u.mature
                                && u.utxo.output.amount == inp.utxo.output.amount
                                && u.utxo.output.addr_hash == inp.utxo.output.addr_hash
                                && u.utxo.output.addr_version == inp.utxo.output.addr_version
                        });
                    if !live_ok {
                        return Err(FedError::PolicyViolation(
                            "melt batch input OutPoint not found as mature UTXO in VAULT_UTXOS_TABLE or live L1 RPC".into(),
                        ));
                    }
                }
            }
            total_in = total_in
                .checked_add(inp.utxo.output.amount)
                .ok_or_else(|| FedError::PolicyViolation("batch input sum overflow".into()))?;
            spent_utxos.push(inp.utxo.clone());
            key_indices.push(derived.index);
        }

        Ok(ValidatedBatchInputs {
            total_in,
            spent_utxos,
            key_indices,
        })
    }

    /// C2 + C3C + C4 shared structural check for anti-zombie sweep transactions used by BOTH
    /// `sign_local_anti_zombie_sweep` and `validate_bft_action::ProposeAntiZombieSweep`.
    pub(super) fn validate_anti_zombie_structure<'a>(
        &self,
        guard: &EngineMutable,
        batch: &'a StoredMeltBatch,
        now_ts: u64,
        input_outpoints: &[OutPoint],
        outputs: &[Output],
    ) -> FedResult<&'a PartialInput> {
        // C3C: Enforce mandatory melt timeout.
        if now_ts.saturating_sub(batch.broadcast_epoch_ts) < self.config.l1_policy.melt_timeout_secs
        {
            return Err(FedError::PolicyViolation(format!(
                "anti-zombie sweep for batch {} rejected before melt_timeout_secs ({}s elapsed < {}s required)",
                batch.batch_id,
                now_ts.saturating_sub(batch.broadcast_epoch_ts),
                self.config.l1_policy.melt_timeout_secs
            )));
        }
        let first_inp = batch
            .spent_inputs
            .first()
            .ok_or_else(|| FedError::Storage("melt batch missing spent_inputs".into()))?;
        // C3C: Extra inputs are permitted ONLY if `first_inp` alone cannot cover single-input fee + DUST_FLOOR.
        let single_input_est_fee = self
            .estimate_multisig_fee(1, 1)
            .max(self.config.hot_signer_policy.min_tx_fee_grains);
        if input_outpoints.len() > 1
            && first_inp.utxo.output.amount >= single_input_est_fee.saturating_add(DUST_FLOOR)
        {
            return Err(FedError::PolicyViolation(
                "anti-zombie sweep extra inputs forbidden when first input already covers fee + DUST_FLOOR".into(),
            ));
        }
        // C4: Must include `batch.spent_inputs[0]` and be sorted strictly ascending by OutPoint.
        if input_outpoints.is_empty() || !input_outpoints.contains(&first_inp.outpoint) {
            return Err(FedError::PolicyViolation(
                "anti-zombie sweep inputs must include batch.spent_inputs[0]".into(),
            ));
        }
        if !input_outpoints.windows(2).all(|w| w[0] < w[1]) {
            return Err(FedError::PolicyViolation(
                "anti-zombie sweep inputs must be sorted strictly ascending by OutPoint".into(),
            ));
        }
        if outputs.len() != 1 {
            return Err(FedError::PolicyViolation(
                "anti-zombie sweep must have exactly 1 Hot Pool self-spend output".into(),
            ));
        }
        // C2: Sweep destination MUST be reserved Hot Payout Pool index 0 and NEVER a deposit quote address.
        let dest = &outputs[0];
        if dest.addr_version != ADDR_VERSION_MULTISIG_SQISIGN_L1
            || dest.amount < DUST_FLOOR
            || !self.is_reserved_hot_index0(guard, &dest.addr_hash)?
        {
            return Err(FedError::PolicyViolation(
                "anti-zombie sweep output must be reserved Hot Payout Pool index 0".into(),
            ));
        }
        Ok(first_inp)
    }

    /// Resolve spent `Utxo`s for an anti-zombie sweep from `batch.spent_inputs[0]` + `VAULT_UTXOS_TABLE`.
    /// When `enforce_reservations` is `Some((batch_id, active_res_other))`, rejects duplicates,
    /// immature extra inputs, and inputs reserved by another active batch.
    fn resolve_anti_zombie_spent_utxos(
        &self,
        first_inp: &PartialInput,
        input_outpoints: &[OutPoint],
        enforce_reservations: Option<(&str, &BTreeMap<OutPoint, String>)>,
    ) -> FedResult<Vec<Utxo>> {
        let local_utxos: BTreeMap<OutPoint, VaultUtxoRecord> = self
            .storage
            .list_vault_utxos()?
            .into_iter()
            .map(|u| (u.outpoint, u))
            .collect();
        let mut seen = BTreeSet::new();
        let mut spent_utxos = Vec::with_capacity(input_outpoints.len());
        for op in input_outpoints {
            if enforce_reservations.is_some() && !seen.insert(*op) {
                return Err(FedError::PolicyViolation(
                    "duplicate input in anti-zombie sweep".into(),
                ));
            }
            if *op == first_inp.outpoint {
                spent_utxos.push(first_inp.utxo.clone());
            } else if let Some(rec) = local_utxos.get(op) {
                if let Some((batch_id, active_res_other)) = enforce_reservations {
                    if !rec.mature
                        || rec
                            .reserved_by_batch
                            .as_deref()
                            .is_some_and(|owner| owner != batch_id)
                        || active_res_other.contains_key(op)
                    {
                        return Err(FedError::PolicyViolation(
                            "anti-zombie sweep extra input is immature or reserved by another batch".into(),
                        ));
                    }
                }
                spent_utxos.push(rec.utxo.clone());
            } else {
                return Err(FedError::NotFound(format!(
                    "anti-zombie sweep input {} missing from VAULT_UTXOS_TABLE",
                    op.height
                )));
            }
        }
        Ok(spent_utxos)
    }

    fn load_batch_tx_and_utxos(
        &self,
        batch: &StoredMeltBatch,
        batch_id: &str,
        is_anti_zombie: bool,
    ) -> FedResult<(Hash32, Transaction, Vec<Utxo>)> {
        if is_anti_zombie {
            let inv_txid = batch.invalidation_txid.ok_or_else(|| {
                FedError::PolicyViolation(format!("batch {batch_id} missing invalidation_txid"))
            })?;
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
            let spent_utxos =
                self.resolve_anti_zombie_spent_utxos(first_inp, &unsigned_tx.inputs, None)?;
            Ok((inv_txid, unsigned_tx, spent_utxos))
        } else {
            let unsigned_tx = batch.decode_tx()?;
            let spent_utxos: Vec<Utxo> =
                batch.spent_inputs.iter().map(|i| i.utxo.clone()).collect();
            Ok((batch.l1_txid, unsigned_tx, spent_utxos))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_local_partial_hot_tx(
        &self,
        guard: &EngineMutable,
        local_id: u8,
        batch_id: &str,
        l1_txid: Hash32,
        unsigned_tx: &Transaction,
        spent_utxos: &[Utxo],
        key_indices: &[u32],
    ) -> FedResult<MeltPartialSig> {
        let sigs = guard
            .vault_keys
            .sign_partial_hot_tx(unsigned_tx, spent_utxos, key_indices)?;
        let mut partial = MeltPartialSig {
            federation_id: self.federation_id,
            batch_id: batch_id.to_string(),
            l1_txid,
            guardian_id: local_id,
            sigs,
            mldsa_sig: Vec::new(),
        };
        partial.mldsa_sig = self.quorum.sign_local_digest(&partial.digest())?.signature;
        Ok(partial)
    }

    /// H1 shared fee-bound, L1 relay-fee floor, & mandatory Hot Pool change check enforced in
    /// BOTH `validate_bft_action` and `sign_local_melt_batch` so a leader can neither burn Hot
    /// Pool UTXOs as L1 fees nor commit an unbroadcastable under-fee / oversized L1 transaction.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn validate_melt_batch_fee_and_change(
        &self,
        unsigned_tx: &Transaction,
        inputs: &[PartialInput],
        num_melts: usize,
        total_in: u64,
        total_out: u64,
        total_payout: u64,
        total_fee_reserve: u64,
        fee_grains: u64,
        change_amount_grains: u64,
        has_change_output: bool,
        enforce_relay_fee_floor: bool,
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
        let distinct_auth = distinct_partial_input_addr_count(inputs);
        let exact_signed_bytes = exact_signed_multisig_tx_bytes(
            unsigned_tx,
            distinct_auth,
            self.config.threshold,
            self.config.guardians.len() as u8,
        );
        let min_relay_fee = min_relay_fee_for_tx_bytes(exact_signed_bytes);
        if enforce_relay_fee_floor {
            if exact_signed_bytes > MAX_L1_TX_SIZE {
                return Err(FedError::PolicyViolation(format!(
                    "melt batch signed tx size {exact_signed_bytes} B exceeds MAX_L1_TX_SIZE ({MAX_L1_TX_SIZE} B)"
                )));
            }
            if fee_grains < min_relay_fee {
                return Err(FedError::PolicyViolation(format!(
                    "melt batch fee_grains {fee_grains} below Scruple L1 minimum relay fee {min_relay_fee} grains for {exact_signed_bytes} B ({MIN_RELAY_FEE_PER_BYTE} grain/B)"
                )));
            }
        }
        let estimated_fee = self.estimate_multisig_fee(inputs.len(), num_melts + 1);
        let min_fee = self.config.hot_signer_policy.min_tx_fee_grains;
        let max_allowed_fee = estimated_fee
            .max(total_fee_reserve)
            .max(min_fee)
            .max(min_relay_fee)
            .saturating_add(DUST_FLOOR);
        if fee_grains > max_allowed_fee {
            return Err(FedError::PolicyViolation(format!(
                "melt batch fee_grains {fee_grains} exceeds maximum allowed {max_allowed_fee}"
            )));
        }
        let with_change_bytes = if has_change_output {
            exact_signed_bytes
        } else {
            exact_signed_bytes.saturating_add(MAX_OUTPUT_ENCODED_LEN)
        };
        let legacy_expected_fee = estimated_fee.min(total_fee_reserve.max(min_fee));
        let expected_fee = compute_melt_batch_fee(
            with_change_bytes,
            total_fee_reserve,
            &self.config.hot_signer_policy,
        )
        .max(legacy_expected_fee);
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

    // -----------------------------------------------------------------------
    // 5. Confirmation, Refund, RBF, Anti-Zombie, & Surplus Sweep Transitions
    // -----------------------------------------------------------------------

    /// Shared atomic confirmation transition used by BOTH v0.1 `finalize_confirmed_batch` and
    /// v0.2 `BftAction::ConfirmMeltBatch`. When `provided_sigs` is `None`, signs per-melt epoch
    /// attestations via `self.quorum.attest_epoch`.
    pub(super) fn apply_confirmed_batch_in_wtx(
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
            let Some(mut m) = FedStorage::load_melt_in_wtx(wtx, qid)? else {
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
            if !m.claimed_htlc_preimages.is_empty() {
                FedStorage::record_htlc_preimages_in_wtx(
                    wtx,
                    in_tree_id,
                    &m.claimed_htlc_preimages,
                )?;
                m.claimed_htlc_preimages.clear();
            }

            // Append held change commitments ONLY NOW that L1 reached standard_confirmations!
            let target_tree = m.out_tree_id.unwrap_or(state.active_tree_id);
            let (change_indices, tree_meta) = if m.pending_out_commitments.is_empty() {
                let tm = FedStorage::load_tree_meta_in_wtx(wtx, target_tree)?
                    .ok_or_else(|| FedError::Storage("missing active tree".into()))?;
                (Vec::new(), tm)
            } else {
                FedStorage::append_commitments_in_wtx(wtx, target_tree, &m.pending_out_commitments)?
            };
            write_indexed_hints_in_wtx(wtx, target_tree, &change_indices, &m.pending_hints)?;

            let burned = m.payout_amount_grains.saturating_add(m.fee_reserve_grains);
            state.total_confirmed_melted_grains =
                state.total_confirmed_melted_grains.saturating_add(burned);
            state.total_swap_fees_grains =
                state.total_swap_fees_grains.saturating_add(m.fee_grains);
            total_fee_reserves = total_fee_reserves.saturating_add(m.fee_reserve_grains);

            let sigs = self.attest_or_use_sigs(
                state,
                target_tree,
                tree_meta.leaf_count,
                tree_meta.current_root,
                provided_sigs,
            )?;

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

        // Unused melt fee reserve accrues to `fee_reserve_grains`, while any L1 miner fee above
        // `total_fee_reserves` (e.g., heavily fragmented multi-input batch meeting `1 grain/B`)
        // draws down `fee_reserve_grains` so reserve accounting remains accurate.
        if total_fee_reserves >= batch.fee_grains {
            state.fee_reserve_grains = state
                .fee_reserve_grains
                .saturating_add(total_fee_reserves - batch.fee_grains);
        } else {
            state.fee_reserve_grains = state
                .fee_reserve_grains
                .saturating_sub(batch.fee_grains - total_fee_reserves);
        }

        batch.state = MeltBatchState::Confirmed;
        FedStorage::write_melt_batch_in_wtx(wtx, batch)?;
        FedStorage::release_batch_utxo_reservations_in_wtx(wtx, &batch.batch_id)?;
        if let Some(active_meta) = FedStorage::load_tree_meta_in_wtx(wtx, state.active_tree_id)? {
            self.maybe_rotate_tree_in_wtx(wtx, state, &active_meta, false)?;
        }
        Ok(last_tree_snap)
    }

    pub(super) fn finalize_confirmed_batch(
        &self,
        state: &mut StoredFederationState,
        batch: &mut StoredMeltBatch,
        confirmations: u64,
    ) -> FedResult<()> {
        let wtx = self.storage.begin_write()?;
        self.apply_confirmed_batch_in_wtx(&wtx, state, batch, confirmations, None)?;
        FedStorage::write_fed_state(&wtx, state)?;
        commit_wtx(wtx)
    }

    pub(super) fn update_batch_confirmations(
        &self,
        batch: &StoredMeltBatch,
        confirmations: u64,
    ) -> FedResult<()> {
        let wtx = self.storage.begin_write()?;
        for qid in &batch.quote_ids {
            if let Some(mut m) = FedStorage::load_melt_in_wtx(&wtx, qid)? {
                m.l1_txid = Some(batch.l1_txid);
                m.confirmations = confirmations;
                m.rbf_count = batch.rbf_count;
                FedStorage::write_melt_in_wtx(&wtx, &m)?;
            }
        }
        commit_wtx(wtx)
    }

    pub(super) fn try_rbf_bump_batch(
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
        self.write_melt_batch_and_commit(batch)?;

        let res = self.rpc.bump_tx(&bump)?;

        batch.l1_txid = new_txid;
        batch.raw_tx_bytes = new_raw;
        batch.fee_grains = res.fee;
        batch.change_amount_grains = new_change_amount;
        batch.change_out_index = new_change_out_index;
        batch.rbf_count += 1;
        batch.last_retry_epoch_ts = now_unix;
        clear_pending_rbf(batch);

        let wtx = self.storage.begin_write()?;
        FedStorage::write_melt_batch_in_wtx(&wtx, batch)?;
        for qid in &batch.quote_ids {
            if let Some(mut m) = FedStorage::load_melt_in_wtx(&wtx, qid)? {
                m.l1_txid = Some(new_txid);
                m.rbf_count = batch.rbf_count;
                FedStorage::write_melt_in_wtx(&wtx, &m)?;
            }
        }
        commit_wtx(wtx)
    }

    /// Mandatory Anti-Zombie Invalidation (SIP-0002 §6.4):
    /// Spends `batch.spent_inputs[0]` (plus additional available Hot Pool UTXOs if the first
    /// input alone is smaller than `sweep_fee + DUST_FLOOR`, strictly excluding actively reserved
    /// and uncredited-deposit UTXOs) back to reserved Hot Pool index 0, committing WAL state
    /// BEFORE broadcasting `submit_tx` (C5).
    pub(super) fn initiate_anti_zombie_invalidation(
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

        let (extras, _, _) = self.select_anti_zombie_extra_inputs(first_inp)?;
        let mut sweep_inputs = Vec::with_capacity(1 + extras.len());
        sweep_inputs.push(abandoned_rec);
        let mut extra_reserved = Vec::with_capacity(extras.len());
        for mut u in extras {
            u.reserved_by_batch = Some(batch.batch_id.clone());
            sweep_inputs.push(u.clone());
            extra_reserved.push(u);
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
        commit_wtx(wtx)?;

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
    pub(super) fn apply_refunded_batch_in_wtx(
        &self,
        wtx: &redb::WriteTransaction,
        state: &mut StoredFederationState,
        batch: &mut StoredMeltBatch,
        provided_sigs: Option<&[GuardianSignature]>,
    ) -> FedResult<Option<(u32, u32, Hash32)>> {
        state.epoch_id += 1;

        let mut last_tree_snap: Option<(u32, u32, Hash32)> = None;
        for qid in &batch.quote_ids {
            let Some(mut m) = FedStorage::load_melt_in_wtx(wtx, qid)? else {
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
                if !m.claimed_htlc_preimages.is_empty() {
                    FedStorage::record_htlc_preimages_in_wtx(
                        wtx,
                        in_tree_id,
                        &m.claimed_htlc_preimages,
                    )?;
                    m.claimed_htlc_preimages.clear();
                }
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

                let sigs = self.attest_or_use_sigs(
                    state,
                    target_tree,
                    tree_meta.leaf_count,
                    tree_meta.current_root,
                    provided_sigs,
                )?;
                m.state = MeltState::Refunded;
                m.refund_leaf_index = Some(refund_idx);
                m.change_leaf_indices = change_indices;
                m.last_epoch_id = state.epoch_id;
                m.last_epoch_timestamp = state.epoch_timestamp;
                m.guardian_sigs = sigs;
                last_tree_snap = Some((target_tree, tree_meta.leaf_count, tree_meta.current_root));
            } else {
                // Path A (Default): Clean Un-spend! Release nullifiers PENDING -> UNSPENT,
                // clear ONLY the secondary `(in_tree_id, nullifiers[0])` melt idempotency key so
                // the recovered note can be melted again under a fresh `request_id` (retaining
                // `req:<old_request_id>` so retries of the old request still return `Refunded`).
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
                        self.attest_or_use_sigs(
                            state,
                            state.active_tree_id,
                            active_meta.leaf_count,
                            active_meta.current_root,
                            None,
                        )?
                    }
                };
                m.state = MeltState::Refunded;
                m.refund_leaf_index = None;
                m.change_leaf_indices.clear();
                m.claimed_htlc_preimages.clear();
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
    pub(super) fn finalize_refunded_batch(
        &self,
        state: &mut StoredFederationState,
        batch: &mut StoredMeltBatch,
    ) -> FedResult<()> {
        let wtx = self.storage.begin_write()?;
        self.apply_refunded_batch_in_wtx(&wtx, state, batch, None)?;
        FedStorage::write_fed_state(&wtx, state)?;
        commit_wtx(wtx)
    }

    fn maybe_sweep_hot_surplus(
        &self,
        mut guard: MutexGuard<'_, EngineMutable>,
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
        let transfer = StoredVaultTransfer {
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
            commit_wtx(wtx)?;
        }

        // Release `self.inner.lock()` BEFORE network broadcast (WAL `Broadcasting` is already durable!).
        drop(guard);

        self.rpc.submit_tx(&tx, false)?;
        // Re-acquire lock & reload before promoting `Broadcasting -> Broadcast` so a concurrent
        // `tick_l1_sync` that already confirmed/expired this transfer is never clobbered.
        {
            let _guard = self.inner.lock().unwrap();
            if let Some(mut cur) = self
                .storage
                .list_vault_transfers()?
                .into_iter()
                .find(|vt| vt.transfer_id == transfer_id)
            {
                if cur.state == VaultTransferState::Broadcasting {
                    cur.state = VaultTransferState::Broadcast;
                    let wtx2 = self.storage.begin_write()?;
                    FedStorage::write_vault_transfer_in_wtx(&wtx2, &cur)?;
                    commit_wtx(wtx2)?;
                }
            }
        }
        Ok(Some(txid))
    }
}

pub(super) fn clear_pending_rbf(batch: &mut StoredMeltBatch) {
    batch.pending_rbf_txid = None;
    batch.pending_rbf_raw_tx_bytes = None;
    batch.pending_rbf_fee_grains = None;
    batch.pending_rbf_change_amount_grains = None;
    batch.pending_rbf_change_out_index = None;
}

/// Find the index and amount of the Hot Pool change output matching `change_descriptor` inside `tx`.
pub(super) fn find_change_output(
    tx: &Transaction,
    change_descriptor: &MultisigDescriptor,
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
