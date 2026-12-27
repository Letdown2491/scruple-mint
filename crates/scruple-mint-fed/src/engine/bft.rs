//! v0.2 Distributed Multi-Server 3-Phase BFT Consensus (`Prepare` -> `PreCommit` -> `Commit`
//! -> `Finalize` / `Replay`), deterministic BFT action validation & application, and quorum
//! attestation helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use scruple_cash_core::{
    compute_mint_quote_attestation_digest_for, parse_bech32m_for_network,
    validate_public_key_curve, FederationStatus, GuardianSignature, Hash32, MeltQuoteRequest,
    MeltState, MintQuoteRequest, MintQuoteState, ADDR_VERSION_MULTISIG_SQISIGN_L1, DUST_FLOOR,
    PK_LEN,
};

use crate::bft::{ConsensusClock, EpochAttestation, StarkVerifier};
use crate::distributed::{
    clock_sample_digest, compute_epoch_chain_hash, BftAction, BftActionOutcome, BftLogEntry,
    BftProposal, BftReplicaState, CommitQc, CommitVote, GovernanceActionKind, GovernanceCert,
    PreCommitQc, PreCommitVote, PrepareQc, PrepareVote, SupplementalQuoteSig, TxConfirmObservation,
    ViewChangeMsg,
};
use crate::error::{FedError, FedResult};
use crate::l1_tx::{MultisigDescriptor, OutPoint, Transaction};
use crate::rpc_client::{ChainInfo, ScrupleL1Rpc, SpendableUtxo, TxInfo};
use crate::storage::{
    FedStorage, MeltBatchState, StoredDepositQuote, StoredEpochHeader, StoredFederationState,
    StoredMeltBatch,
};
use crate::vault::{ConservationInputs, VaultTier, VaultUtxoRecord, MAX_MELTS_PER_BATCH};

use super::ecash::{
    hash_melt_request, hash_mint_request, hash_swap_request, melt_record_to_quote,
    melt_record_to_response, validate_enabled_lock_witnesses, validate_melt_lock_witnesses,
    validate_melt_shape, validate_swap_shape, verify_input_locks, MintCheck,
};
use super::l1_sync::{
    derive_supplemental_quote_id, is_supplemental_quote_id, plan_confirm_deposit_chunks,
    quote_credited_txids,
};
use super::{
    active_tree_snapshot_in_wtx, commit_wtx, parse_melt_batch_seq, EngineMutable, FederationEngine,
    MAX_MELT_BATCH_SEQ_SKEW,
};

/// Maximum distinct `(txid, out_index)` entries permitted in a single `ConfirmDeposit` action
/// (bounds off-lock L1 `get_tx` RPC fan-out against DoS).
const MAX_CONFIRM_DEPOSIT_OUTPOINTS: usize = 128;

enum ActionOffLockContext {
    ProposeMeltBatch {
        conservation: ConservationInputs,
        live_utxos: BTreeMap<OutPoint, SpendableUtxo>,
    },
    ConfirmDeposit {
        chain_info: ChainInfo,
        ds_txids: BTreeSet<String>,
        txs: BTreeMap<Hash32, Option<TxInfo>>,
    },
    MarkMeltBroadcast {
        tx_info: Option<TxInfo>,
        ds_txids: BTreeSet<String>,
    },
    ConfirmMeltBatch {
        chain_info: ChainInfo,
        tx_info: Option<TxInfo>,
        ds_txids: BTreeSet<String>,
    },
    ProposeAntiZombieSweep {
        orig_tx_info: Option<TxInfo>,
    },
    RefundMeltBatch {
        chain_info: ChainInfo,
        orig_tx_info: Option<TxInfo>,
        inv_tx_info: Option<TxInfo>,
        ds_txids: BTreeSet<String>,
    },
}

struct ValidatedActionData {
    mint_commitments: Option<Vec<Hash32>>,
}

impl<R: ScrupleL1Rpc, V: StarkVerifier> FederationEngine<R, V> {
    // -----------------------------------------------------------------------
    // 1. Replica State, Leader Election, Clock Samples, & Action Builders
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
        let local_id = self.require_local_guardian_id()?;
        let digest = clock_sample_digest(&self.federation_id, epoch_seq, local_id, timestamp_unix);
        let sig = self.quorum.sign_local_digest(&digest)?;
        Ok((local_id, timestamp_unix, sig.signature))
    }

    /// Construct a deterministic `BftAction::CreateMintQuote` for BFT proposal WITHOUT mutating
    /// local storage (intended for the round leader before calling [`Self::build_proposal`]).
    pub fn build_create_mint_quote_action(&self, req: &MintQuoteRequest) -> FedResult<BftAction> {
        validate_public_key_curve(&req.claim_pubkey)?;
        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let slot =
            self.prepare_new_mint_quote_slot(&mut guard, &mut state, req.amount_grains, false)?;
        Ok(BftAction::CreateMintQuote {
            quote_id: slot.quote_id,
            deposit_index: slot.derivation_index,
            amount_grains: req.amount_grains,
            created_unix: slot.created_unix,
            expiry_unix: slot.expiry_unix,
            monitor_until_unix: slot.monitor_until_unix,
            is_hot_address: slot.tier == VaultTier::HotPayoutPool,
            address: slot.address,
            claim_pubkey: Some(req.claim_pubkey),
        })
    }

    /// Construct a deterministic `BftAction::CreateMeltQuote` for BFT proposal WITHOUT mutating
    /// local storage.
    pub fn build_create_melt_quote_action(&self, req: MeltQuoteRequest) -> FedResult<BftAction> {
        let _guard = self.inner.lock().unwrap();
        let state = self.load_state()?;
        let (_, _, fee_reserve_grains) = self.validate_melt_quote_request(&state, &req, true)?;
        let quote_id = format!("mlq_{:016x}", state.next_quote_seq);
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
        let local_id = self.require_local_guardian_id()?;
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
        proposal.proposer_sig = self.quorum.sign_local_digest(&digest)?.signature;
        Ok(proposal)
    }

    /// Construct a signed [`ViewChangeMsg`] requesting transition to `new_view` (preserving any
    /// durable `PrepareLock` including `locked_action_digest` and `locked_proposal` from
    /// `BFT_LOCK_TABLE`).
    pub fn build_view_change(&self, new_view: u64) -> FedResult<ViewChangeMsg> {
        let local_id = self.require_local_guardian_id()?;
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
        msg.sig = self.quorum.sign_local_digest(&msg.digest())?.signature;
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
        self.lock_prepare_qc_in_replica(
            &mut replica,
            proposal,
            prepare_qc,
            prop_hash,
            action_digest,
        )
    }

    // -----------------------------------------------------------------------
    // 2. 3-Phase BFT Handlers (`Prepare` -> `PreCommit` -> `Commit` -> `Finalize` / `Replay`)
    // -----------------------------------------------------------------------

    /// Phase-1 Prepare handler: independently verifies the proposal header, leader signature,
    /// anti-equivocation & `PrepareLock` safety invariants (honoring view-independent
    /// `locked_action_digest` and cryptographically bound `high_qc.action_digest`), and full
    /// [`BftAction`] semantics (including off-lock STARK verification, quorum L1 observations,
    /// and Hot Pool policy), durably persists the Prepare vote lock in `BFT_LOCK_TABLE` BEFORE
    /// returning a signed [`PrepareVote`].
    pub fn handle_prepare(&self, proposal: &BftProposal) -> FedResult<PrepareVote> {
        let local_id = self.require_local_guardian_id()?;
        if proposal.federation_id != self.federation_id {
            return Err(FedError::Quorum("proposal federation_id mismatch".into()));
        }
        // Fast-fail stale/misaligned epochs BEFORE running proposer ML-DSA-65, `high_qc`, or
        // off-lock STARK verification (re-checked atomically under `self.inner` below).
        let pre_replica = self.bft_replica_state()?;
        self.check_replica_chain_alignment(
            &pre_replica,
            proposal.epoch_seq,
            &proposal.prev_epoch_hash,
            Some(proposal.view),
            "proposal",
        )?;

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

        // Perform heavy STARK verification & optional L1 conservation/UTXO/tx RPC checks off-lock (#7).
        self.verify_action_stark_off_lock(&proposal.action, false)?;
        let off_lock_ctx = self.prefetch_action_l1_context_off_lock(&proposal.action, false)?;

        let mut guard = self.inner.lock().unwrap();
        let state = self.load_state()?;
        let mut replica = self.bft_replica_state()?;

        self.check_replica_chain_alignment(
            &replica,
            proposal.epoch_seq,
            &proposal.prev_epoch_hash,
            Some(proposal.view),
            "proposal",
        )?;

        // Byzantine anti-equivocation lock: NEVER sign two distinct proposals at the same (epoch_seq, view)!
        if let Some((voted_seq, voted_view, voted_hash)) = replica.voted_prepare {
            if voted_seq == proposal.epoch_seq && voted_view == proposal.view {
                if voted_hash != prop_hash {
                    return Err(FedError::Quorum(format!(
                        "equivocation rejected: already voted Prepare for a different proposal at (epoch_seq={}, view={})",
                        proposal.epoch_seq, proposal.view
                    )));
                }
                return self.sign_prepare_vote(
                    proposal.epoch_seq,
                    proposal.view,
                    prop_hash,
                    action_digest,
                    local_id,
                );
            }
        }

        // PrepareLock safety (Tendermint / HotStuff unlock rule):
        // Accept ONLY if (a) exact same `action_digest`, OR (b) verified `high_qc.view > locked_view`.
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
        let _ = self.validate_bft_action(
            &mut guard,
            &state,
            proposal.epoch_seq,
            proposal.epoch_timestamp,
            &proposal.action,
            false,
            off_lock_ctx.as_ref(),
        )?;

        // DURABLE SAFETY LOCK: persist `voted_prepare` to `redb` BEFORE emitting signed PrepareVote!
        replica.voted_prepare = Some((proposal.epoch_seq, proposal.view, prop_hash));
        replica.current_view = replica.current_view.max(proposal.view);
        let wtx = self.storage.begin_write()?;
        FedStorage::write_bft_replica_state_in_wtx(&wtx, &replica)?;
        commit_wtx(wtx)?;

        self.sign_prepare_vote(
            proposal.epoch_seq,
            proposal.view,
            prop_hash,
            action_digest,
            local_id,
        )
    }

    /// Phase-2 PreCommit handler (C1): verifies `prepare_qc` (`>= M` valid ML-DSA-65
    /// [`PrepareVote`]s bound to `(epoch_seq, view, prop_hash, action_digest)`), durably persists
    /// `locked_prepare_qc` + `locked_action_digest` in `BFT_LOCK_TABLE`, and returns a signed
    /// [`PreCommitVote`] under `DOMAIN_BFT_PRECOMMIT`.
    ///
    /// Guarantees that before ANY honest replica irreversibly applies state in Phase-3 Commit,
    /// `>= M` guardians are durably locked on `PrepareQc` in `redb`.
    pub fn handle_pre_commit(
        &self,
        proposal: &BftProposal,
        prepare_qc: &PrepareQc,
    ) -> FedResult<PreCommitVote> {
        let local_id = self.require_local_guardian_id()?;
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
            return self.sign_pre_commit_vote(
                proposal.epoch_seq,
                proposal.view,
                prop_hash,
                action_digest,
                local_id,
            );
        }

        // Verify chain alignment and view monotonicity before durably locking in redb.
        {
            let _guard = self.inner.lock().unwrap();
            let mut replica = self.bft_replica_state()?;
            self.check_replica_chain_alignment(
                &replica,
                proposal.epoch_seq,
                &proposal.prev_epoch_hash,
                Some(proposal.view),
                "PreCommit",
            )?;
            self.lock_prepare_qc_in_replica(
                &mut replica,
                proposal,
                prepare_qc,
                prop_hash,
                action_digest,
            )?;
        }

        self.sign_pre_commit_vote(
            proposal.epoch_seq,
            proposal.view,
            prop_hash,
            action_digest,
            local_id,
        )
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
        let local_id = self.require_local_guardian_id()?;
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
            let mq_targets =
                self.sign_action_mint_quote_targets(&existing.proposal.action, None)?;
            let cv = self.build_signed_commit_vote(
                existing.epoch_seq,
                existing.proposal.view,
                prop_hash,
                existing.commit_qc.result_epoch_id,
                existing.commit_qc.result_tree_id,
                existing.commit_qc.result_leaf_count,
                existing.commit_qc.result_anchor_root,
                existing.commit_qc.epoch_timestamp,
                local_id,
                att_sig.signature,
                &mq_targets,
            )?;
            let outcome =
                self.reconstruct_outcome_for_committed_action(&existing.proposal.action)?;
            return Ok((cv, outcome));
        }

        // Defensive off-lock STARK verification & optional L1 conservation/UTXO/tx RPC checks (#7).
        self.verify_action_stark_off_lock(&proposal.action, false)?;
        let off_lock_ctx = self.prefetch_action_l1_context_off_lock(&proposal.action, false)?;

        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let mut replica = self.bft_replica_state()?;

        self.check_replica_chain_alignment(
            &replica,
            proposal.epoch_seq,
            &proposal.prev_epoch_hash,
            None,
            "commit",
        )?;

        self.validate_proposal_timestamp(&state, proposal.epoch_timestamp, &proposal.action)?;
        let validated = self.validate_bft_action(
            &mut guard,
            &state,
            proposal.epoch_seq,
            proposal.epoch_timestamp,
            &proposal.action,
            false,
            off_lock_ctx.as_ref(),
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
                validated.mint_commitments,
            )?;

        let att = self.make_epoch_attestation(&state, res_tree_id, res_leaf_count, res_anchor_root);
        let att_sig = self.quorum.sign_local_digest(&att.digest())?;
        let mq_sig_targets = self.sign_action_mint_quote_targets(&proposal.action, Some(&wtx))?;
        let cv = self.build_signed_commit_vote(
            proposal.epoch_seq,
            proposal.view,
            prop_hash,
            state.epoch_id,
            res_tree_id,
            res_leaf_count,
            res_anchor_root,
            state.epoch_timestamp,
            local_id,
            att_sig.signature.clone(),
            &mq_sig_targets,
        )?;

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

        self.persist_committed_epoch_in_wtx(
            wtx,
            &mut guard,
            &mut replica,
            &state,
            &log_entry,
            &proposal.prev_epoch_hash,
            &prop_hash,
            res_tree_id,
            res_leaf_count,
            res_anchor_root,
            initial_sigs,
            false,
        )?;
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

        let mq_sigs_to_persist =
            self.extract_commit_qc_mint_quote_sigs(&entry_pre.proposal.action, commit_qc, false)?;

        let _guard = self.inner.lock().unwrap();
        let mut entry = self
            .storage
            .load_bft_log_entry(epoch_seq)?
            .ok_or_else(|| FedError::NotFound(format!("bft log entry {epoch_seq}")))?;
        if entry.proposal != entry_pre.proposal
            || entry.result_anchor_root != entry_pre.result_anchor_root
            || entry.result_epoch_id != entry_pre.result_epoch_id
        {
            return Err(FedError::Quorum(
                "local bft log entry changed concurrently during finalize".into(),
            ));
        }

        let state = self.load_state()?;
        let active_tree_id = self
            .storage
            .load_epoch(entry.result_epoch_id)?
            .map(|h| h.active_tree_id)
            .unwrap_or(state.active_tree_id);
        entry.commit_qc = commit_qc.clone();

        let wtx = self.storage.begin_write()?;
        FedStorage::write_bft_log_entry_in_wtx(&wtx, &entry)?;
        self.write_epoch_and_prune_in_wtx(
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
        commit_wtx(wtx)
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

        let replay_mq_sigs =
            self.extract_commit_qc_mint_quote_sigs(&entry.proposal.action, &entry.commit_qc, true)?;

        // Verify STARK proofs and prefetch L1 verification context off-lock before acquiring state mutex.
        self.verify_action_stark_off_lock(&entry.proposal.action, true)?;
        let off_lock_ctx =
            self.prefetch_action_l1_context_off_lock(&entry.proposal.action, true)?;

        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let mut replica = self.bft_replica_state()?;
        self.check_replica_chain_alignment(
            &replica,
            entry.epoch_seq,
            &entry.proposal.prev_epoch_hash,
            None,
            "replay",
        )?;

        self.validate_proposal_timestamp(
            &state,
            entry.proposal.epoch_timestamp,
            &entry.proposal.action,
        )?;
        let validated = self.validate_bft_action(
            &mut guard,
            &state,
            entry.epoch_seq,
            entry.proposal.epoch_timestamp,
            &entry.proposal.action,
            true,
            off_lock_ctx.as_ref(),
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
                validated.mint_commitments,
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

        self.persist_committed_epoch_in_wtx(
            wtx,
            &mut guard,
            &mut replica,
            &state,
            entry,
            &entry.proposal.prev_epoch_hash,
            &prop_hash,
            res_tree_id,
            res_leaf_count,
            res_anchor_root,
            att_sigs,
            true,
        )
    }

    // -----------------------------------------------------------------------
    // 3. BFT Envelope, Vote, Lock, & Persistence Helpers
    // -----------------------------------------------------------------------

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

    fn check_replica_chain_alignment(
        &self,
        replica: &BftReplicaState,
        epoch_seq: u64,
        prev_epoch_hash: &Hash32,
        view: Option<u64>,
        ctx: &str,
    ) -> FedResult<()> {
        if epoch_seq != replica.current_epoch_seq + 1 {
            return Err(FedError::Quorum(format!(
                "{ctx} epoch_seq {epoch_seq} != expected {}",
                replica.current_epoch_seq + 1
            )));
        }
        if *prev_epoch_hash != replica.last_epoch_hash {
            return Err(FedError::Quorum(format!(
                "{ctx} prev_epoch_hash does not match replica last_epoch_hash"
            )));
        }
        if let Some(v) = view {
            if v < replica.current_view {
                return Err(FedError::Quorum(format!(
                    "stale {ctx} view {v} < current_view {}",
                    replica.current_view
                )));
            }
        }
        Ok(())
    }

    fn lock_prepare_qc_in_replica(
        &self,
        replica: &mut BftReplicaState,
        proposal: &BftProposal,
        prepare_qc: &PrepareQc,
        prop_hash: Hash32,
        action_digest: Hash32,
    ) -> FedResult<()> {
        if replica.locked_action_digest.is_none() || proposal.view >= replica.locked_view {
            replica.locked_proposal_hash = Some(prop_hash);
            replica.locked_action_digest = Some(action_digest);
            replica.locked_view = proposal.view;
            replica.locked_prepare_qc = Some(prepare_qc.clone());
            replica.locked_proposal = Some(Box::new(proposal.clone()));
            replica.current_view = replica.current_view.max(proposal.view);
            let wtx = self.storage.begin_write()?;
            FedStorage::write_bft_replica_state_in_wtx(&wtx, replica)?;
            commit_wtx(wtx)?;
        }
        Ok(())
    }

    fn sign_prepare_vote(
        &self,
        epoch_seq: u64,
        view: u64,
        proposal_hash: Hash32,
        action_digest: Hash32,
        voter_id: u8,
    ) -> FedResult<PrepareVote> {
        let mut vote = PrepareVote {
            federation_id: self.federation_id,
            epoch_seq,
            view,
            proposal_hash,
            action_digest,
            voter_id,
            sig: Vec::new(),
        };
        vote.sig = self.quorum.sign_local_digest(&vote.digest())?.signature;
        Ok(vote)
    }

    fn sign_pre_commit_vote(
        &self,
        epoch_seq: u64,
        view: u64,
        proposal_hash: Hash32,
        action_digest: Hash32,
        voter_id: u8,
    ) -> FedResult<PreCommitVote> {
        let mut vote = PreCommitVote {
            federation_id: self.federation_id,
            epoch_seq,
            view,
            proposal_hash,
            action_digest,
            voter_id,
            sig: Vec::new(),
        };
        vote.sig = self.quorum.sign_local_digest(&vote.digest())?.signature;
        Ok(vote)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_signed_commit_vote(
        &self,
        epoch_seq: u64,
        view: u64,
        proposal_hash: Hash32,
        result_epoch_id: u64,
        result_tree_id: u32,
        result_leaf_count: u32,
        result_anchor_root: Hash32,
        epoch_timestamp: u64,
        voter_id: u8,
        attestation_sig: Vec<u8>,
        mq_targets: &[(String, GuardianSignature)],
    ) -> FedResult<CommitVote> {
        let mint_quote_sig = mq_targets.first().map(|(_, s)| s.signature.clone());
        let extra_mint_quote_sigs: Vec<SupplementalQuoteSig> = mq_targets
            .iter()
            .skip(1)
            .map(|(qid, s)| SupplementalQuoteSig {
                quote_id: qid.clone(),
                signature: s.signature.clone(),
            })
            .collect();
        let mut cv = CommitVote {
            federation_id: self.federation_id,
            epoch_seq,
            view,
            proposal_hash,
            result_epoch_id,
            result_tree_id,
            result_leaf_count,
            result_anchor_root,
            epoch_timestamp,
            voter_id,
            commit_sig: Vec::new(),
            attestation_sig,
            mint_quote_sig,
            extra_mint_quote_sigs,
        };
        cv.commit_sig = self
            .quorum
            .sign_local_digest(&cv.commit_digest())?
            .signature;
        Ok(cv)
    }

    fn sign_action_mint_quote_targets(
        &self,
        action: &BftAction,
        wtx: Option<&redb::WriteTransaction>,
    ) -> FedResult<Vec<(String, GuardianSignature)>> {
        match action {
            BftAction::CreateMintQuote {
                quote_id,
                address,
                amount_grains,
                expiry_unix,
                claim_pubkey,
                ..
            } => {
                let mq_digest = compute_mint_quote_attestation_digest_for(
                    &self.federation_id,
                    quote_id,
                    address,
                    *amount_grains,
                    *expiry_unix,
                    claim_pubkey.as_ref(),
                );
                Ok(vec![(
                    quote_id.clone(),
                    self.quorum.sign_local_digest(&mq_digest)?,
                )])
            }
            BftAction::ConfirmDeposit {
                quote_id,
                credited_outpoints,
                ..
            } => {
                let sups = match wtx {
                    Some(tx) => Self::load_confirm_deposit_supplementals_in_wtx(
                        tx,
                        quote_id,
                        credited_outpoints,
                    )?,
                    None => {
                        self.load_confirm_deposit_supplementals(quote_id, credited_outpoints)?
                    }
                };
                let mut targets = Vec::with_capacity(sups.len());
                for sup in sups {
                    let mq_digest = compute_mint_quote_attestation_digest_for(
                        &self.federation_id,
                        &sup.quote_id,
                        &sup.address,
                        sup.requested_amount_grains,
                        sup.expiry_unix,
                        sup.claim_pubkey.as_ref(),
                    );
                    targets.push((sup.quote_id, self.quorum.sign_local_digest(&mq_digest)?));
                }
                Ok(targets)
            }
            _ => Ok(Vec::new()),
        }
    }

    fn extract_commit_qc_mint_quote_sigs(
        &self,
        action: &BftAction,
        commit_qc: &CommitQc,
        plan_from_parent: bool,
    ) -> FedResult<Vec<(String, Vec<GuardianSignature>)>> {
        match action {
            BftAction::CreateMintQuote {
                quote_id,
                address,
                amount_grains,
                expiry_unix,
                claim_pubkey,
                ..
            } => Ok(vec![(
                quote_id.clone(),
                commit_qc.verify_and_extract_mint_quote_sigs(
                    &self.quorum,
                    &self.federation_id,
                    quote_id,
                    address,
                    *amount_grains,
                    *expiry_unix,
                    claim_pubkey.as_ref(),
                )?,
            )]),
            BftAction::ConfirmDeposit {
                quote_id,
                confirmed_grains,
                credited_outpoints,
                ..
            } if commit_qc.votes.iter().any(|v| v.mint_quote_sig.is_some()) => {
                struct SupplementalAttestTarget {
                    quote_id: String,
                    address: String,
                    amount_grains: u64,
                    expiry_unix: u64,
                    claim_pubkey: Option<[u8; PK_LEN]>,
                }
                let targets: Vec<SupplementalAttestTarget> = if plan_from_parent {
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
                    supplementals
                        .into_iter()
                        .map(|(sup_id, chunk_grains)| SupplementalAttestTarget {
                            quote_id: sup_id,
                            address: parent.address.clone(),
                            amount_grains: chunk_grains,
                            expiry_unix: parent.expiry_unix,
                            claim_pubkey: parent.claim_pubkey,
                        })
                        .collect()
                } else {
                    self.load_confirm_deposit_supplementals(quote_id, credited_outpoints)?
                        .into_iter()
                        .map(|s| SupplementalAttestTarget {
                            quote_id: s.quote_id,
                            address: s.address,
                            amount_grains: s.requested_amount_grains,
                            expiry_unix: s.expiry_unix,
                            claim_pubkey: s.claim_pubkey,
                        })
                        .collect()
                };
                let mut extracted = Vec::with_capacity(targets.len());
                for (idx, target) in targets.into_iter().enumerate() {
                    let sigs = if idx == 0 {
                        commit_qc.verify_and_extract_mint_quote_sigs(
                            &self.quorum,
                            &self.federation_id,
                            &target.quote_id,
                            &target.address,
                            target.amount_grains,
                            target.expiry_unix,
                            target.claim_pubkey.as_ref(),
                        )?
                    } else {
                        commit_qc.verify_and_extract_extra_mint_quote_sigs(
                            &self.quorum,
                            &self.federation_id,
                            &target.quote_id,
                            &target.address,
                            target.amount_grains,
                            target.expiry_unix,
                            target.claim_pubkey.as_ref(),
                        )?
                    };
                    extracted.push((target.quote_id, sigs));
                }
                Ok(extracted)
            }
            _ => Ok(Vec::new()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn persist_committed_epoch_in_wtx(
        &self,
        wtx: redb::WriteTransaction,
        guard: &mut EngineMutable,
        replica: &mut BftReplicaState,
        state: &StoredFederationState,
        log_entry: &BftLogEntry,
        prev_epoch_hash: &Hash32,
        prop_hash: &Hash32,
        res_tree_id: u32,
        res_leaf_count: u32,
        res_anchor_root: Hash32,
        epoch_sigs: Vec<GuardianSignature>,
        prune_epochs: bool,
    ) -> FedResult<()> {
        replica.current_epoch_seq = log_entry.epoch_seq;
        replica.current_view = 0;
        replica.locked_proposal_hash = None;
        replica.locked_action_digest = None;
        replica.locked_view = 0;
        replica.locked_prepare_qc = None;
        replica.locked_proposal = None;
        replica.voted_prepare = None;
        replica.last_epoch_hash = compute_epoch_chain_hash(
            &self.federation_id,
            prev_epoch_hash,
            log_entry.epoch_seq,
            prop_hash,
            &res_anchor_root,
        );

        let hdr = StoredEpochHeader {
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            active_tree_id: state.active_tree_id,
            tree_id: res_tree_id,
            leaf_count: res_leaf_count,
            anchor_root: res_anchor_root,
            guardian_sigs: epoch_sigs,
        };
        if prune_epochs {
            self.write_epoch_and_prune_in_wtx(&wtx, &hdr)?;
        } else {
            FedStorage::write_epoch(&wtx, &hdr)?;
        }
        FedStorage::write_bft_log_entry_in_wtx(&wtx, log_entry)?;
        FedStorage::write_bft_replica_state_in_wtx(&wtx, replica)?;
        FedStorage::write_hot_signer_in_wtx(&wtx, &guard.hot_signer)?;
        FedStorage::write_fed_state(&wtx, state)?;
        commit_wtx(wtx)?;

        guard.clock.epoch_timestamp = state.epoch_timestamp;
        Ok(())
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

    pub(super) fn verify_action_stark_off_lock(
        &self,
        action: &BftAction,
        is_replay: bool,
    ) -> FedResult<()> {
        let allow_sha256_htlc = is_replay || self.config.enable_sha256_htlc;
        match action {
            BftAction::Swap { req } => {
                validate_swap_shape(req, &self.config.fees, &self.config.limits)?;
                validate_enabled_lock_witnesses(&req.lock_witnesses, allow_sha256_htlc)?;
                if self
                    .cached_swap_response_with_hash(req, hash_swap_request(req))?
                    .is_some()
                {
                    return Ok(());
                }
                self.verify_swap_stark_off_lock(req)
            }
            BftAction::Melt { req } => {
                validate_melt_shape(req, &self.config.limits)?;
                if self
                    .cached_melt_response_with_hash(req, hash_melt_request(req))?
                    .is_some()
                {
                    return Ok(());
                }
                validate_melt_lock_witnesses(&req.lock_witnesses, allow_sha256_htlc, is_replay)?;
                let quote_snap = self
                    .storage
                    .load_melt(&req.quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt quote {}", req.quote_id)))?;
                let _ = self.verify_melt_stark_off_lock(req, &quote_snap)?;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn prefetch_action_l1_context_off_lock(
        &self,
        action: &BftAction,
        is_replay: bool,
    ) -> FedResult<Option<ActionOffLockContext>> {
        match action {
            BftAction::ProposeMeltBatch { inputs, .. } => {
                if is_replay {
                    return Ok(None);
                }
                let conservation = self.compute_conservation_inputs_off_lock()?;
                let live_utxos = self.prefetch_missing_utxos_off_lock(inputs)?;
                Ok(Some(ActionOffLockContext::ProposeMeltBatch {
                    conservation,
                    live_utxos,
                }))
            }
            BftAction::ConfirmDeposit {
                l1_txid,
                credited_outpoints,
                ..
            } => {
                if credited_outpoints.is_empty()
                    || credited_outpoints.len() > MAX_CONFIRM_DEPOSIT_OUTPOINTS
                    || !credited_outpoints.windows(2).all(|w| w[0] < w[1])
                    || !credited_outpoints.iter().any(|(t, _)| t == l1_txid)
                {
                    // Let `validate_bft_action` return the canonical deterministic error without
                    // issuing unnecessary L1 RPC calls.
                    return Ok(None);
                }
                let chain_info = self.rpc.info()?;
                let ds_txids: BTreeSet<String> = self
                    .rpc
                    .dsproofs()?
                    .into_iter()
                    .map(|d| d.original_txid)
                    .collect();
                let mut txs = BTreeMap::new();
                for (txid, _) in credited_outpoints {
                    if !txs.contains_key(txid) {
                        txs.insert(*txid, self.rpc.get_tx(txid)?);
                    }
                }
                Ok(Some(ActionOffLockContext::ConfirmDeposit {
                    chain_info,
                    ds_txids,
                    txs,
                }))
            }
            BftAction::MarkMeltBroadcast { l1_txid, .. } => {
                let tx_info = self.rpc.get_tx(l1_txid)?;
                let ds_txids: BTreeSet<String> = self
                    .rpc
                    .dsproofs()?
                    .into_iter()
                    .map(|d| d.original_txid)
                    .collect();
                Ok(Some(ActionOffLockContext::MarkMeltBroadcast {
                    tx_info,
                    ds_txids,
                }))
            }
            BftAction::ConfirmMeltBatch { batch_id, .. } => {
                let Some(batch) = self.storage.load_melt_batch(batch_id)? else {
                    return Ok(None);
                };
                let chain_info = self.rpc.info()?;
                let tx_info = self.rpc.get_tx(&batch.l1_txid)?;
                let ds_txids: BTreeSet<String> = self
                    .rpc
                    .dsproofs()?
                    .into_iter()
                    .map(|d| d.original_txid)
                    .collect();
                Ok(Some(ActionOffLockContext::ConfirmMeltBatch {
                    chain_info,
                    tx_info,
                    ds_txids,
                }))
            }
            BftAction::ProposeAntiZombieSweep { batch_id, .. } => {
                let Some(batch) = self.storage.load_melt_batch(batch_id)? else {
                    return Ok(None);
                };
                let orig_tx_info = self.rpc.get_tx(&batch.l1_txid)?;
                Ok(Some(ActionOffLockContext::ProposeAntiZombieSweep {
                    orig_tx_info,
                }))
            }
            BftAction::RefundMeltBatch {
                batch_id,
                invalidation_txid,
                ..
            } => {
                let Some(batch) = self.storage.load_melt_batch(batch_id)? else {
                    return Ok(None);
                };
                let chain_info = self.rpc.info()?;
                let orig_tx_info = self.rpc.get_tx(&batch.l1_txid)?;
                let inv_tx_info = self.rpc.get_tx(invalidation_txid)?;
                let ds_txids: BTreeSet<String> = self
                    .rpc
                    .dsproofs()?
                    .into_iter()
                    .map(|d| d.original_txid)
                    .collect();
                Ok(Some(ActionOffLockContext::RefundMeltBatch {
                    chain_info,
                    orig_tx_info,
                    inv_tx_info,
                    ds_txids,
                }))
            }
            _ => Ok(None),
        }
    }

    fn decode_verified_l1_tx(
        info: &TxInfo,
        expected_txid: &Hash32,
        ctx: &str,
    ) -> FedResult<Transaction> {
        let raw = hex::decode(info.raw_hex.trim()).map_err(|e| {
            FedError::PolicyViolation(format!("{ctx}: invalid raw_hex from local L1 RPC: {e}"))
        })?;
        let tx = Transaction::from_bytes(&raw).map_err(|e| {
            FedError::PolicyViolation(format!("{ctx}: failed to decode L1 tx bytes: {e}"))
        })?;
        if tx.txid() != *expected_txid {
            return Err(FedError::PolicyViolation(format!(
                "{ctx}: L1 txid {} does not match expected {}",
                hex::encode(tx.txid()),
                hex::encode(expected_txid)
            )));
        }
        Ok(tx)
    }

    fn verify_l1_tx_matches_template(
        info: &TxInfo,
        expected_txid: &Hash32,
        template_bytes: &[u8],
        ctx: &str,
    ) -> FedResult<()> {
        let l1_tx = Self::decode_verified_l1_tx(info, expected_txid, ctx)?;
        let expected_tx = Transaction::from_bytes(template_bytes)?;
        if l1_tx.inputs != expected_tx.inputs || l1_tx.outputs != expected_tx.outputs {
            return Err(FedError::PolicyViolation(format!(
                "{ctx}: L1 transaction inputs/outputs do not match committed batch template"
            )));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // 4. Deterministic BFT Action Validation & Quorum Helpers
    // -----------------------------------------------------------------------

    fn verify_gov_cert(
        &self,
        cert: &GovernanceCert,
        kind: GovernanceActionKind,
        payload_hash: &Hash32,
        proposal_epoch_seq: u64,
    ) -> FedResult<()> {
        cert.verify(
            &self.quorum,
            &self.federation_id,
            kind,
            payload_hash,
            proposal_epoch_seq,
        )?;
        if self.storage.is_gov_cert_used(&cert.digest())? {
            return Err(FedError::InvalidRequest(
                "governance certificate already used".into(),
            ));
        }
        Ok(())
    }

    fn verify_tx_obs_quorum(
        &self,
        expected_txid: &Hash32,
        observations: &[TxConfirmObservation],
        min_confs_if_confirmed: Option<u64>,
    ) -> FedResult<()> {
        let label = if min_confs_if_confirmed.is_some() {
            "TxConfirmObservations"
        } else {
            "unconfirmed TxConfirmObservations"
        };
        let valid = self.count_distinct_quorum(observations, label, |obs| {
            let status_ok = match min_confs_if_confirmed {
                Some(min_confs) => obs.confirmed && obs.confirmations >= min_confs,
                None => !obs.confirmed && obs.confirmations == 0,
            };
            (obs.federation_id == self.federation_id
                && &obs.l1_txid == expected_txid
                && status_ok
                && obs.verify(&self.quorum).is_ok())
            .then_some(obs.guardian_id)
        })?;
        if valid < self.quorum.threshold as usize {
            return Err(FedError::Quorum(match min_confs_if_confirmed {
                Some(min_confs) => format!(
                    "tx {} confirmation requires >= {} distinct valid TxConfirmObservations (>= {} confs), got {valid}",
                    hex::encode(expected_txid),
                    self.quorum.threshold,
                    min_confs,
                ),
                None => format!(
                    "ProposeAntiZombieSweep for tx {} requires >= {} distinct valid unconfirmed TxConfirmObservations (confirmations == 0), got {valid}",
                    hex::encode(expected_txid),
                    self.quorum.threshold,
                ),
            }));
        }
        Ok(())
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
        off_lock_ctx: Option<&ActionOffLockContext>,
    ) -> FedResult<ValidatedActionData> {
        let std_confs = self.config.l1_policy.standard_confirmations;
        let empty = ValidatedActionData {
            mint_commitments: None,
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
                address,
                claim_pubkey,
            } => {
                if quote_id.trim().is_empty()
                    || quote_id.len() > 128
                    || !quote_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    || is_supplemental_quote_id(quote_id)
                {
                    return Err(FedError::InvalidRequest("invalid quote_id".into()));
                }
                match claim_pubkey {
                    Some(pk) => validate_public_key_curve(pk)?,
                    None if !is_replay => {
                        return Err(FedError::InvalidRequest(
                            "CreateMintQuote requires a valid SQIsign claim_pubkey".into(),
                        ));
                    }
                    None => {}
                }
                if self.storage.load_deposit(quote_id)?.is_some() {
                    return Err(FedError::Conflict(format!(
                        "mint quote {quote_id} already exists"
                    )));
                }
                self.validate_mint_quote_request(state, *amount_grains, !is_replay)?;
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
                let tier = if *is_hot_address {
                    VaultTier::HotPayoutPool
                } else {
                    VaultTier::ColdReserve
                };
                // C2 + H1: Index 0 reserved for internal change/sweep/refill; strictly sequential indices.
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
                Ok(empty)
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
                if credited_outpoints.is_empty() {
                    return Err(FedError::InvalidRequest(
                        "ConfirmDeposit requires at least one credited outpoint".into(),
                    ));
                }
                if credited_outpoints.len() > MAX_CONFIRM_DEPOSIT_OUTPOINTS {
                    return Err(FedError::InvalidRequest(format!(
                        "ConfirmDeposit credited_outpoints length {} exceeds maximum {MAX_CONFIRM_DEPOSIT_OUTPOINTS}",
                        credited_outpoints.len()
                    )));
                }
                if !credited_outpoints.windows(2).all(|w| w[0] < w[1]) {
                    return Err(FedError::InvalidRequest(
                        "ConfirmDeposit credited_outpoints must be strictly sorted and unique"
                            .into(),
                    ));
                }
                if !credited_outpoints.is_empty()
                    && !credited_outpoints.iter().any(|(t, _)| t == l1_txid)
                {
                    return Err(FedError::InvalidRequest(
                        "ConfirmDeposit l1_txid must appear in credited_outpoints".into(),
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
                // H3: Enforce standard_confirmations for expired, Paid/Issued top-ups, paused fast confs, or > cap.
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
                let min_obs_confs = (*confirmations).max(needed);
                let valid = self.count_distinct_quorum(
                    observations,
                    "ConfirmDeposit observations",
                    |obs| {
                        (obs.federation_id == self.federation_id
                            && obs.quote_id == *quote_id
                            && obs.l1_txid == *l1_txid
                            && obs.confirmed_grains == *confirmed_grains
                            && obs.confirmations >= min_obs_confs
                            && obs.credited_outpoints == *credited_outpoints
                            && obs.verify(&self.quorum).is_ok())
                        .then_some(obs.guardian_id)
                    },
                )?;
                if valid < self.quorum.threshold as usize {
                    return Err(FedError::Quorum(format!(
                        "ConfirmDeposit requires >= {} distinct valid DepositObservations (>= {min_obs_confs} confs), got {valid}",
                        self.quorum.threshold
                    )));
                }
                // C-01: Independently verify every credited L1 transaction, output address,
                // amount sum, confirmation depth (>= claimed `*confirmations` and `>= needed`),
                // coinbase maturity, and double-spend status on THIS guardian's local L1 full node
                // on BOTH live rounds and catch-up replay!
                let Some(ActionOffLockContext::ConfirmDeposit {
                    chain_info,
                    ds_txids,
                    txs,
                }) = off_lock_ctx
                else {
                    return Err(FedError::Storage(
                        "missing off-lock L1 verification context for ConfirmDeposit".into(),
                    ));
                };
                let max_possible_confs = chain_info.height.saturating_add(1);
                if *confirmations > max_possible_confs {
                    return Err(FedError::PolicyViolation(format!(
                        "ConfirmDeposit confirmations {confirmations} exceeds local L1 tip height + 1 ({max_possible_confs})"
                    )));
                }
                let (expected_addr_ver, expected_addr_hash) =
                    parse_bech32m_for_network(&q.address, self.config.network)?;
                if expected_addr_hash != q.addr_hash {
                    return Err(FedError::Storage(
                        "stored mint quote address hash mismatch".into(),
                    ));
                }
                let min_local_confs = (*confirmations).max(needed);
                let mut decoded_txs: BTreeMap<Hash32, Transaction> = BTreeMap::new();
                for (txid, _) in credited_outpoints {
                    if decoded_txs.contains_key(txid) {
                        continue;
                    }
                    let info = txs.get(txid).and_then(|opt| opt.as_ref()).ok_or_else(|| {
                        FedError::PolicyViolation(format!(
                            "ConfirmDeposit L1 tx {} not found on local L1 node",
                            hex::encode(txid)
                        ))
                    })?;
                    if info.status != "confirmed" || info.confirmations < min_local_confs {
                        return Err(FedError::PolicyViolation(format!(
                            "ConfirmDeposit L1 tx {} is not confirmed at >= {min_local_confs} confs on local L1 node (status={}, confs={})",
                            hex::encode(txid),
                            info.status,
                            info.confirmations
                        )));
                    }
                    if info.double_spend_detected || ds_txids.contains(&info.txid) {
                        return Err(FedError::PolicyViolation(format!(
                            "ConfirmDeposit L1 tx {} flagged with double-spend proof on local L1 node",
                            hex::encode(txid)
                        )));
                    }
                    if info.is_coinbase
                        && chain_info.coinbase_maturity > 0
                        && info.confirmations < chain_info.coinbase_maturity
                    {
                        return Err(FedError::PolicyViolation(format!(
                            "ConfirmDeposit coinbase tx {} immature ({} < {} confs)",
                            hex::encode(txid),
                            info.confirmations,
                            chain_info.coinbase_maturity
                        )));
                    }
                    let parsed = Self::decode_verified_l1_tx(info, txid, "ConfirmDeposit")?;
                    decoded_txs.insert(*txid, parsed);
                }
                let mut verified_total = 0u64;
                for (txid, out_index) in credited_outpoints {
                    let parsed = decoded_txs.get(txid).ok_or_else(|| {
                        FedError::Storage("missing decoded deposit L1 transaction".into())
                    })?;
                    let out = parsed.outputs.get(*out_index as usize).ok_or_else(|| {
                        FedError::PolicyViolation(format!(
                            "ConfirmDeposit outpoint {}:{} does not exist in L1 transaction",
                            hex::encode(txid),
                            out_index
                        ))
                    })?;
                    if out.addr_version != expected_addr_ver || out.addr_hash != expected_addr_hash
                    {
                        return Err(FedError::PolicyViolation(format!(
                            "ConfirmDeposit outpoint {}:{} does not pay mint quote {quote_id} deposit address",
                            hex::encode(txid),
                            out_index
                        )));
                    }
                    verified_total = verified_total.checked_add(out.amount).ok_or_else(|| {
                        FedError::PolicyViolation("ConfirmDeposit output sum overflow".into())
                    })?;
                }
                if verified_total != *confirmed_grains {
                    return Err(FedError::PolicyViolation(format!(
                        "ConfirmDeposit confirmed_grains {confirmed_grains} != local L1 verified output sum {verified_total}"
                    )));
                }
                Ok(empty)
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
                let expected_txids = quote_credited_txids(&q);
                let valid = self.count_distinct_quorum(
                    observations,
                    "RecordFastConfReorg observations",
                    |obs| {
                        let txid_ok = expected_txids.is_empty()
                            || expected_txids.contains(&obs.missing_l1_txid);
                        (obs.federation_id == self.federation_id
                            && obs.quote_id == *quote_id
                            && obs.amount_grains == q.credited_grains
                            && txid_ok
                            && obs.verify(&self.quorum).is_ok())
                        .then_some(obs.guardian_id)
                    },
                )?;
                if valid < self.quorum.threshold as usize {
                    return Err(FedError::Quorum(format!(
                        "RecordFastConfReorg requires >= {} distinct valid FastConfReorgObservations, got {valid}",
                        self.quorum.threshold
                    )));
                }
                Ok(empty)
            }
            BftAction::Mint { req } => {
                match self.validate_mint_request(state, req, hash_mint_request(req), is_replay)? {
                    MintCheck::AlreadyIssued(_) => Ok(empty),
                    MintCheck::Ready(commitments) => Ok(ValidatedActionData {
                        mint_commitments: Some(commitments),
                    }),
                }
            }
            BftAction::Swap { req } => {
                validate_swap_shape(req, &self.config.fees, &self.config.limits)?;
                if self
                    .cached_swap_response_with_hash(req, hash_swap_request(req))?
                    .is_some()
                {
                    return Ok(empty);
                }
                self.validate_trees_and_anchor(
                    state.active_tree_id,
                    req.in_tree_id,
                    req.out_tree_id,
                    &req.anchor_root,
                )?;
                self.ensure_nullifiers_unspent_read(req.in_tree_id, &req.nullifiers)?;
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
                    is_replay || self.config.enable_sha256_htlc,
                )?;
                Ok(empty)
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
                let (_, _, expected_reserve) =
                    self.validate_melt_quote_request(state, req, !is_replay)?;
                if *fee_reserve_grains != expected_reserve {
                    return Err(FedError::InvalidRequest(format!(
                        "fee_reserve_grains {fee_reserve_grains} != policy fee reserve {expected_reserve}"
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
                let expected_expiry = created_unix.saturating_add(self.config.melt_quote_ttl_secs);
                if *expiry_unix != expected_expiry {
                    return Err(FedError::InvalidRequest(format!(
                        "melt quote expiry_unix {expiry_unix} != expected {expected_expiry}"
                    )));
                }
                // M-03: Enforce canonical deterministic melt quote ID matching `state.next_quote_seq`.
                let expected_quote_id = format!("mlq_{:016x}", state.next_quote_seq);
                if quote_id != &expected_quote_id {
                    return Err(FedError::InvalidRequest(format!(
                        "melt quote_id {quote_id:?} != canonical {expected_quote_id:?}"
                    )));
                }
                Ok(empty)
            }
            BftAction::Melt { req } => {
                validate_melt_shape(req, &self.config.limits)?;
                if self
                    .cached_melt_response_with_hash(req, hash_melt_request(req))?
                    .is_some()
                {
                    return Ok(empty);
                }
                let quote = self.load_unpaid_melt_for_ts(&req.quote_id, proposal_ts)?;
                self.validate_trees_and_anchor(
                    state.active_tree_id,
                    req.in_tree_id,
                    req.out_tree_id,
                    &req.anchor_root,
                )?;
                self.ensure_nullifiers_unspent_read(req.in_tree_id, &req.nullifiers)?;
                let melt_amount = quote
                    .payout_amount_grains
                    .checked_add(quote.fee_reserve_grains)
                    .ok_or_else(|| FedError::InvalidRequest("melt_amount overflow".into()))?;
                validate_melt_lock_witnesses(
                    &req.lock_witnesses,
                    is_replay || self.config.enable_sha256_htlc,
                    is_replay,
                )?;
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
                    is_replay || self.config.enable_sha256_htlc,
                )?;
                Ok(empty)
            }
            BftAction::ProposeMeltBatch { .. } => {
                self.validate_bft_propose_melt_batch(
                    guard,
                    state.next_batch_seq,
                    proposal_ts,
                    action,
                    is_replay,
                    off_lock_ctx,
                )?;
                Ok(empty)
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
                // C-02: Verify transaction is present on local L1 (mempool or confirmed) and
                // matches the committed batch template. During historical replay (`is_replay`),
                // a previously broadcast tx may have since been evicted from mempool before an
                // anti-zombie sweep, so `None` is tolerated on replay (settlement still requires
                // confirmed local L1 presence in `ConfirmMeltBatch` / `RefundMeltBatch`), while
                // any present tx is still template-verified.
                let Some(ActionOffLockContext::MarkMeltBroadcast { tx_info, ds_txids }) =
                    off_lock_ctx
                else {
                    return Err(FedError::Storage(
                        "missing off-lock L1 verification context for MarkMeltBroadcast".into(),
                    ));
                };
                if let Some(info) = tx_info.as_ref() {
                    if (info.status != "mempool" && info.status != "confirmed")
                        || info.double_spend_detected
                        || ds_txids.contains(&info.txid)
                    {
                        return Err(FedError::PolicyViolation(format!(
                            "MarkMeltBroadcast L1 tx {} has invalid status {} or double-spend flag",
                            hex::encode(l1_txid),
                            info.status
                        )));
                    }
                    Self::verify_l1_tx_matches_template(
                        info,
                        l1_txid,
                        &batch.raw_tx_bytes,
                        "MarkMeltBroadcast",
                    )?;
                } else if !is_replay {
                    return Err(FedError::PolicyViolation(format!(
                        "MarkMeltBroadcast L1 tx {} not found in local mempool or chain",
                        hex::encode(l1_txid)
                    )));
                }
                Ok(empty)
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
                // C-02: Require `>= M` observations attesting to AT LEAST `*confirmations` (closing
                // the `confirmations = u64::MAX` inflation bypass on both live and replay paths).
                self.verify_tx_obs_quorum(
                    &batch.l1_txid,
                    observations,
                    Some((*confirmations).max(std_confs)),
                )?;
                // C-02: Independently verify on-chain settlement, exact confirmation depth
                // (`>= claimed *confirmations` and `>= standard_confirmations`), and exact batch
                // inputs/outputs on THIS guardian's local L1 full node on BOTH live and replay!
                let Some(ActionOffLockContext::ConfirmMeltBatch {
                    chain_info,
                    tx_info,
                    ds_txids,
                }) = off_lock_ctx
                else {
                    return Err(FedError::Storage(
                        "missing off-lock L1 verification context for ConfirmMeltBatch".into(),
                    ));
                };
                let max_possible_confs = chain_info.height.saturating_add(1);
                if *confirmations > max_possible_confs {
                    return Err(FedError::PolicyViolation(format!(
                        "ConfirmMeltBatch confirmations {confirmations} exceeds local L1 tip height + 1 ({max_possible_confs})"
                    )));
                }
                let info = tx_info.as_ref().ok_or_else(|| {
                    FedError::PolicyViolation(format!(
                        "ConfirmMeltBatch L1 tx {} not found on local L1 node",
                        hex::encode(batch.l1_txid)
                    ))
                })?;
                let min_local_confs = (*confirmations).max(std_confs);
                if info.status != "confirmed" || info.confirmations < min_local_confs {
                    return Err(FedError::PolicyViolation(format!(
                        "ConfirmMeltBatch L1 tx {} not confirmed at >= {min_local_confs} confs on local L1 node (status={}, confs={})",
                        hex::encode(batch.l1_txid),
                        info.status,
                        info.confirmations
                    )));
                }
                if info.double_spend_detected || ds_txids.contains(&info.txid) {
                    return Err(FedError::PolicyViolation(format!(
                        "ConfirmMeltBatch L1 tx {} flagged with double-spend proof on local L1 node",
                        hex::encode(batch.l1_txid)
                    )));
                }
                Self::verify_l1_tx_matches_template(
                    info,
                    &batch.l1_txid,
                    &batch.raw_tx_bytes,
                    "ConfirmMeltBatch",
                )?;
                Ok(empty)
            }
            BftAction::ProposeAntiZombieSweep { .. } => {
                self.validate_bft_propose_anti_zombie_sweep(
                    guard,
                    proposal_ts,
                    action,
                    is_replay,
                    off_lock_ctx,
                )?;
                Ok(empty)
            }
            BftAction::RefundMeltBatch {
                batch_id,
                invalidation_txid,
                observations,
            } => {
                // C1: RefundMeltBatch MUST bind strictly to a BFT-committed anti-zombie sweep.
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
                self.verify_tx_obs_quorum(invalidation_txid, observations, Some(std_confs))?;
                // C-02: Independently verify on THIS guardian's local L1 full node that the
                // original melt batch is NOT confirmed and the committed anti-zombie invalidation
                // sweep IS confirmed with >= standard_confirmations and exact inputs/outputs
                // on BOTH live rounds and catch-up replay!
                let Some(ActionOffLockContext::RefundMeltBatch {
                    chain_info,
                    orig_tx_info,
                    inv_tx_info,
                    ds_txids,
                }) = off_lock_ctx
                else {
                    return Err(FedError::Storage(
                        "missing off-lock L1 verification context for RefundMeltBatch".into(),
                    ));
                };
                if orig_tx_info
                    .as_ref()
                    .is_some_and(|i| i.status == "confirmed" || i.confirmations > 0)
                {
                    return Err(FedError::PolicyViolation(format!(
                        "RefundMeltBatch rejected: original melt batch tx {} is confirmed on local L1 node",
                        hex::encode(batch.l1_txid)
                    )));
                }
                let inv_info = inv_tx_info.as_ref().ok_or_else(|| {
                    FedError::PolicyViolation(format!(
                        "RefundMeltBatch invalidation tx {} not found on local L1 node",
                        hex::encode(invalidation_txid)
                    ))
                })?;
                if inv_info.status != "confirmed" || inv_info.confirmations < std_confs {
                    return Err(FedError::PolicyViolation(format!(
                        "RefundMeltBatch invalidation tx {} not confirmed at >= {std_confs} confs on local L1 node (status={}, confs={})",
                        hex::encode(invalidation_txid),
                        inv_info.status,
                        inv_info.confirmations
                    )));
                }
                if inv_info.confirmations > chain_info.height.saturating_add(1)
                    || inv_info.double_spend_detected
                    || ds_txids.contains(&inv_info.txid)
                {
                    return Err(FedError::PolicyViolation(format!(
                        "RefundMeltBatch invalidation tx {} failed local L1 sanity/double-spend check",
                        hex::encode(invalidation_txid)
                    )));
                }
                let inv_template = batch.invalidation_raw_tx_bytes.as_ref().ok_or_else(|| {
                    FedError::Storage(format!(
                        "batch {batch_id} missing invalidation_raw_tx_bytes"
                    ))
                })?;
                Self::verify_l1_tx_matches_template(
                    inv_info,
                    invalidation_txid,
                    inv_template,
                    "RefundMeltBatch",
                )?;
                Ok(empty)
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
                // H-05: Prevent unbounded consensus clock ratcheting beyond local wall clock on
                // BOTH live proposals and historical catch-up replay!
                if *epoch_timestamp == 0
                    || (state.epoch_timestamp > 0 && *epoch_timestamp <= state.epoch_timestamp)
                {
                    return Err(FedError::InvalidRequest(format!(
                        "AdvanceClock epoch_timestamp {epoch_timestamp} must strictly advance past {}",
                        state.epoch_timestamp
                    )));
                }
                let wall_now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let max_allowed = wall_now.saturating_add(self.config.max_clock_step_secs);
                if wall_now > 0 && *epoch_timestamp > max_allowed {
                    return Err(FedError::PolicyViolation(format!(
                        "AdvanceClock epoch_timestamp {epoch_timestamp} exceeds local wall clock ({wall_now}) + max_clock_step_secs ({}s)",
                        self.config.max_clock_step_secs
                    )));
                }
                Ok(empty)
            }
            BftAction::RotateTree { force, gov_cert } => {
                if *force {
                    let cert = gov_cert.as_ref().ok_or_else(|| {
                        FedError::PolicyViolation(
                            "RotateTree { force: true } requires an operator-quorum GovernanceCert"
                                .into(),
                        )
                    })?;
                    self.verify_gov_cert(
                        cert,
                        GovernanceActionKind::ForceRotateTree,
                        &GovernanceCert::payload_hash_force_rotate_tree(),
                        proposal_epoch_seq,
                    )?;
                    if self
                        .storage
                        .has_inflight_melts_targeting_tree(state.active_tree_id)?
                    {
                        return Err(FedError::Conflict(format!(
                            "cannot rotate active tree {} while in-flight melts target it",
                            state.active_tree_id
                        )));
                    }
                }
                Ok(empty)
            }
            BftAction::PruneTree { tree_id, gov_cert } => {
                self.verify_gov_cert(
                    gov_cert,
                    GovernanceActionKind::PruneTree,
                    &GovernanceCert::payload_hash_prune_tree(*tree_id),
                    proposal_epoch_seq,
                )?;
                let _ = self.validate_prune_tree_eligibility(*tree_id, proposal_ts)?;
                Ok(empty)
            }
            BftAction::EnterMigrating {
                target_fed_id,
                deadline_unix,
                gov_cert,
            } => {
                self.verify_gov_cert(
                    gov_cert,
                    GovernanceActionKind::EnterMigrating,
                    &GovernanceCert::payload_hash_enter_migrating(target_fed_id, *deadline_unix),
                    proposal_epoch_seq,
                )?;
                self.validate_enter_migrating(target_fed_id, *deadline_unix, proposal_ts)?;
                Ok(empty)
            }
            BftAction::ResetCircuitBreaker { gov_cert } => {
                self.verify_gov_cert(
                    gov_cert,
                    GovernanceActionKind::ResetCircuitBreaker,
                    &GovernanceCert::payload_hash_reset_circuit_breaker(),
                    proposal_epoch_seq,
                )?;
                Ok(empty)
            }
            BftAction::ResetFastConfs { gov_cert } => {
                self.verify_gov_cert(
                    gov_cert,
                    GovernanceActionKind::ResetFastConfs,
                    &GovernanceCert::payload_hash_reset_fast_confs(),
                    proposal_epoch_seq,
                )?;
                Ok(empty)
            }
        }
    }

    fn validate_bft_propose_melt_batch(
        &self,
        guard: &mut EngineMutable,
        local_next_batch_seq: u64,
        proposal_ts: u64,
        action: &BftAction,
        is_replay: bool,
        off_lock_ctx: Option<&ActionOffLockContext>,
    ) -> FedResult<()> {
        let BftAction::ProposeMeltBatch {
            batch_id,
            melt_quote_ids,
            inputs,
            outputs,
            fee_grains,
            change_amount_grains,
            change_out_index,
            unsigned_tx_bytes,
            l1_txid,
        } = action
        else {
            unreachable!();
        };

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
                "ProposeMeltBatch inputs must be sorted strictly ascending by OutPoint".into(),
            ));
        }
        if !tx.outputs.windows(2).all(|w| w[0] <= w[1]) {
            return Err(FedError::PolicyViolation(
                "ProposeMeltBatch outputs must be canonically sorted".into(),
            ));
        }

        let (live_utxos_opt, conservation_opt) = match off_lock_ctx {
            Some(ActionOffLockContext::ProposeMeltBatch {
                conservation,
                live_utxos,
            }) => (Some(live_utxos), Some(*conservation)),
            _ => (None, None),
        };
        let mut melts = self.validate_batch_melts_and_payouts(melt_quote_ids, None)?;
        let validated_inputs =
            self.validate_melt_batch_inputs(guard, inputs, None, is_replay, false, live_utxos_opt)?;

        // Verify outputs match approved melt payouts + optional Hot Pool index 0 change output.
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
                if out.addr_version != ADDR_VERSION_MULTISIG_SQISIGN_L1
                    || !self.is_reserved_hot_index0(guard, &out.addr_hash)?
                {
                    return Err(FedError::PolicyViolation(
                        "change output must be reserved Hot Payout Pool index 0".into(),
                    ));
                }
                saw_change = true;
                continue;
            }
            let key = (out.addr_version, out.addr_hash, out.amount);
            let cnt = melts.expected_payouts.get_mut(&key).ok_or_else(|| {
                FedError::PolicyViolation("unauthorized payout output in melt batch".into())
            })?;
            if *cnt == 0 {
                return Err(FedError::PolicyViolation(
                    "duplicate unauthorized payout output in melt batch".into(),
                ));
            }
            *cnt -= 1;
        }
        if melts.expected_payouts.values().any(|&c| c != 0) {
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
            &tx,
            inputs,
            melt_quote_ids.len(),
            validated_inputs.total_in,
            total_out,
            melts.total_payout,
            melts.total_fee_reserve,
            *fee_grains,
            *change_amount_grains,
            saw_change,
            !is_replay,
        )?;

        // H-04: Canonical batch ID, sequence-skew bound, and deterministic hot-signer policy
        // (circuit breaker, rolling hourly/daily outflow limits, locked nullifiers, bind_digest,
        // dust floor) are 100% deterministic across replicas and MUST be enforced on BOTH live
        // proposals AND catch-up replay!
        let seq = parse_melt_batch_seq(batch_id).ok_or_else(|| {
            FedError::InvalidRequest(format!(
                "melt batch id {batch_id:?} is not canonical mb_<16 lowercase hex digits>"
            ))
        })?;
        let local_next = local_next_batch_seq;
        let max_seq = local_next.saturating_add(MAX_MELT_BATCH_SEQ_SKEW);
        if seq > max_seq {
            return Err(FedError::InvalidRequest(format!(
                "melt batch id {batch_id} sequence {seq} exceeds local next_batch_seq {local_next} by more than {MAX_MELT_BATCH_SEQ_SKEW}"
            )));
        }
        if is_replay {
            guard.hot_signer.check_melt_batch_deterministic_policy(
                proposal_ts,
                &melts.approved,
                true,
            )?;
        } else {
            let conservation = conservation_opt.ok_or_else(|| {
                FedError::Storage(
                    "missing off-lock conservation inputs for ProposeMeltBatch".into(),
                )
            })?;
            guard.hot_signer.check_melt_batch_policy(
                proposal_ts,
                conservation,
                &melts.approved,
                true,
            )?;
        }
        Ok(())
    }

    fn validate_bft_propose_anti_zombie_sweep(
        &self,
        guard: &EngineMutable,
        proposal_ts: u64,
        action: &BftAction,
        is_replay: bool,
        off_lock_ctx: Option<&ActionOffLockContext>,
    ) -> FedResult<()> {
        let BftAction::ProposeAntiZombieSweep {
            batch_id,
            invalidation_txid,
            inputs,
            outputs,
            fee_grains,
            unsigned_tx_bytes,
            unconfirmed_observations,
        } = action
        else {
            unreachable!();
        };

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
        let input_ops: Vec<OutPoint> = inputs.iter().map(|i| i.outpoint).collect();
        let first_batch_inp =
            self.validate_anti_zombie_structure(guard, &batch, proposal_ts, &input_ops, outputs)?;
        self.verify_tx_obs_quorum(&batch.l1_txid, unconfirmed_observations, None)?;
        // C-02: Verify on THIS guardian's local L1 node that the original melt batch tx is NOT
        // already confirmed before proposing or replaying an anti-zombie invalidation sweep.
        let Some(ActionOffLockContext::ProposeAntiZombieSweep { orig_tx_info }) = off_lock_ctx
        else {
            return Err(FedError::Storage(
                "missing off-lock L1 verification context for ProposeAntiZombieSweep".into(),
            ));
        };
        if orig_tx_info
            .as_ref()
            .is_some_and(|i| i.status == "confirmed" || i.confirmations > 0)
        {
            return Err(FedError::PolicyViolation(format!(
                "ProposeAntiZombieSweep rejected: original melt batch tx {} is already confirmed on local L1 node",
                hex::encode(batch.l1_txid)
            )));
        }

        if !inputs.iter().any(|i| i == first_batch_inp) {
            return Err(FedError::PolicyViolation(
                "ProposeAntiZombieSweep inputs must include exact batch.spent_inputs[0]".into(),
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
        let deposit_addrs = if !is_replay {
            self.storage.deposit_addr_hashes()?
        } else {
            BTreeSet::new()
        };

        let mut seen_ops = BTreeSet::new();
        let mut total_in = 0u64;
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
                    FedError::PolicyViolation("ProposeAntiZombieSweep input not in vault".into())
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
                        "ProposeAntiZombieSweep extra input not found in VAULT_UTXOS_TABLE".into(),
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
                        "ProposeAntiZombieSweep extra input mismatch, immature, or reserved".into(),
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
        if tx.inputs != input_ops || tx.outputs != *outputs {
            return Err(FedError::InvalidRequest(
                "ProposeAntiZombieSweep unsigned_tx inputs/outputs mismatch".into(),
            ));
        }
        let dest = &outputs[0];
        if total_in != dest.amount.saturating_add(*fee_grains) {
            return Err(FedError::PolicyViolation(
                "ProposeAntiZombieSweep conservation mismatch".into(),
            ));
        }
        let est_fee = self
            .estimate_multisig_fee(inputs.len(), 1)
            .max(self.config.hot_signer_policy.min_tx_fee_grains);
        if *fee_grains > est_fee.saturating_add(DUST_FLOOR) {
            return Err(FedError::PolicyViolation(format!(
                "ProposeAntiZombieSweep fee_grains {fee_grains} exceeds bound {}",
                est_fee.saturating_add(DUST_FLOOR)
            )));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // 5. Deterministic BFT Action Application & Signature Patching
    // -----------------------------------------------------------------------

    /// Deterministically apply a validated [`BftAction`] inside an open ACID `WriteTransaction`.
    /// Returns `(outcome, result_tree_id, result_leaf_count, result_anchor_root)`.
    #[allow(clippy::too_many_arguments)]
    fn apply_bft_action_in_wtx(
        &self,
        wtx: &redb::WriteTransaction,
        guard: &mut EngineMutable,
        state: &mut StoredFederationState,
        committed_epoch_seq: u64,
        action: &BftAction,
        attestation_sigs: &[GuardianSignature],
        precomputed_mint_commitments: Option<Vec<Hash32>>,
    ) -> FedResult<(BftActionOutcome, u32, u32, Hash32)> {
        let ok_active = |wtx: &redb::WriteTransaction,
                         tree_id: u32,
                         outcome: BftActionOutcome|
         -> FedResult<(BftActionOutcome, u32, u32, Hash32)> {
            let (tid, lc, root) = active_tree_snapshot_in_wtx(wtx, tree_id)?;
            Ok((outcome, tid, lc, root))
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
                claim_pubkey,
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

                let (required_confirmations, used_fast) =
                    self.required_confirmations_for_new_quote(state, *amount_grains);
                let stored = Self::new_stored_deposit_quote(
                    quote_id.clone(),
                    tier,
                    *deposit_index,
                    derived.address,
                    derived.addr_hash,
                    *amount_grains,
                    required_confirmations,
                    used_fast,
                    *created_unix,
                    *expiry_unix,
                    *monitor_until_unix,
                    *claim_pubkey,
                    Vec::new(),
                );
                FedStorage::write_deposit_in_wtx(wtx, &stored)?;
                ok_active(
                    wtx,
                    state.active_tree_id,
                    BftActionOutcome::MintQuote(stored.to_public()),
                )
            }
            BftAction::ConfirmDeposit {
                quote_id,
                l1_txid,
                confirmed_grains,
                confirmations,
                credited_outpoints,
                ..
            } => {
                let mut q = FedStorage::load_deposit_in_wtx(wtx, quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("mint quote {quote_id}")))?;
                state.epoch_id += 1;
                let mut new_txids: Vec<Hash32> = vec![*l1_txid];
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
                    let sup = self.build_supplemental_deposit_quote(
                        &q,
                        sup_id.clone(),
                        chunk_grains,
                        *confirmations,
                        state.epoch_timestamp,
                        *l1_txid,
                        new_txids.clone(),
                        Vec::new(),
                    );
                    if !q.additional_quote_ids.contains(&sup_id) {
                        q.additional_quote_ids.push(sup_id);
                    }
                    created_sups.push(sup);
                }

                let (mark_qid, outcome_quote) = if let Some(new_credited) = primary_new_credit {
                    if matches!(
                        q.state,
                        MintQuoteState::Unpaid
                            | MintQuoteState::SeenMempool
                            | MintQuoteState::Expired
                    ) {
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
                    (q.quote_id.clone(), q.to_public())
                } else {
                    let mark_qid = created_sups
                        .first()
                        .map(|s| s.quote_id.clone())
                        .unwrap_or_else(|| q.quote_id.clone());
                    let pub_q = created_sups
                        .first()
                        .map(StoredDepositQuote::to_public)
                        .unwrap_or_else(|| q.to_public());
                    (mark_qid, pub_q)
                };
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
                ok_active(
                    wtx,
                    state.active_tree_id,
                    BftActionOutcome::MintQuote(outcome_quote),
                )
            }
            BftAction::RecordFastConfReorg { quote_id, .. } => {
                let mut q = FedStorage::load_deposit_in_wtx(wtx, quote_id)?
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
                ok_active(wtx, state.active_tree_id, BftActionOutcome::Applied)
            }
            BftAction::Mint { req } => {
                let (resp, tid, lc, root) = self.apply_mint_in_wtx(
                    wtx,
                    state,
                    req,
                    hash_mint_request(req),
                    precomputed_mint_commitments,
                    Some(attestation_sigs),
                )?;
                Ok((BftActionOutcome::MintResponse(resp), tid, lc, root))
            }
            BftAction::Swap { req } => {
                let (resp, tid, lc, root) = self.apply_swap_in_wtx(
                    wtx,
                    state,
                    req,
                    hash_swap_request(req),
                    Some(attestation_sigs),
                )?;
                Ok((BftActionOutcome::SwapResponse(resp), tid, lc, root))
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
                let record = self.new_stored_melt_record(
                    quote_id.clone(),
                    req.address.clone(),
                    addr_ver,
                    addr_hash,
                    req.amount_grains,
                    *fee_reserve_grains,
                    req.speed,
                    *created_unix,
                    *expiry_unix,
                    state,
                );
                FedStorage::write_melt_in_wtx(wtx, &record)?;
                ok_active(
                    wtx,
                    state.active_tree_id,
                    BftActionOutcome::MeltQuote(melt_record_to_quote(&record)),
                )
            }
            BftAction::Melt { req } => {
                // Deterministic across all replicas regardless of local L1 RPC UTXO view!
                let (resp, tid, lc, root) = self.apply_melt_in_wtx(
                    wtx,
                    state,
                    req,
                    hash_melt_request(req),
                    MeltState::Pending,
                    Some(attestation_sigs),
                )?;
                Ok((BftActionOutcome::MeltResponse(resp), tid, lc, root))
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
                // Keep PR #11's lenient parse here: this runs when replaying committed history,
                // so it must compute the same counter as guardians on earlier versions. New
                // proposals are held to the canonical form in `validate_bft_propose_melt_batch`.
                let committed_seq = batch_id
                    .strip_prefix("mb_")
                    .and_then(|hex_seq| u64::from_str_radix(hex_seq, 16).ok());
                state.next_batch_seq = match committed_seq {
                    Some(s) => state.next_batch_seq.max(s.saturating_add(1)),
                    None => state.next_batch_seq.saturating_add(1),
                };

                let mut total_payout = 0u64;
                for qid in melt_quote_ids {
                    let mut m = FedStorage::load_melt_in_wtx(wtx, qid)?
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

                let input_ops: BTreeSet<OutPoint> = inputs.iter().map(|i| i.outpoint).collect();
                self.reserve_utxo_outpoints_in_wtx(wtx, &input_ops, batch_id)?;
                ok_active(
                    wtx,
                    state.active_tree_id,
                    BftActionOutcome::MeltBatchProposed {
                        batch_id: batch_id.clone(),
                        l1_txid: *l1_txid,
                    },
                )
            }
            BftAction::MarkMeltBroadcast { batch_id, l1_txid } => {
                let mut batch = FedStorage::load_melt_batch_in_wtx(wtx, batch_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
                state.epoch_id += 1;
                batch.state = MeltBatchState::Broadcast;
                FedStorage::write_melt_batch_in_wtx(wtx, &batch)?;
                for qid in &batch.quote_ids {
                    if let Some(mut m) = FedStorage::load_melt_in_wtx(wtx, qid)? {
                        m.state = MeltState::Broadcast;
                        m.l1_txid = Some(*l1_txid);
                        FedStorage::write_melt_in_wtx(wtx, &m)?;
                    }
                }
                ok_active(wtx, state.active_tree_id, BftActionOutcome::Applied)
            }
            BftAction::ConfirmMeltBatch {
                batch_id,
                confirmations,
                ..
            } => {
                let mut batch = FedStorage::load_melt_batch_in_wtx(wtx, batch_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
                let last_tree_snap = self.apply_confirmed_batch_in_wtx(
                    wtx,
                    state,
                    &mut batch,
                    *confirmations,
                    Some(attestation_sigs),
                )?;
                let (tid, lc, root) = match last_tree_snap {
                    Some(s) => s,
                    None => active_tree_snapshot_in_wtx(wtx, state.active_tree_id)?,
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
                let mut batch = FedStorage::load_melt_batch_in_wtx(wtx, batch_id)?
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

                self.reserve_utxo_outpoints_in_wtx(wtx, &extra_ops, &batch.batch_id)?;
                ok_active(
                    wtx,
                    state.active_tree_id,
                    BftActionOutcome::AntiZombieSweepProposed {
                        batch_id: batch_id.clone(),
                        invalidation_txid: *invalidation_txid,
                    },
                )
            }
            BftAction::RefundMeltBatch {
                batch_id,
                invalidation_txid,
                ..
            } => {
                let mut batch = FedStorage::load_melt_batch_in_wtx(wtx, batch_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt batch {batch_id}")))?;
                batch.invalidation_txid = Some(*invalidation_txid);
                let last_tree_snap = self.apply_refunded_batch_in_wtx(
                    wtx,
                    state,
                    &mut batch,
                    Some(attestation_sigs),
                )?;
                let (tid, lc, root) = match last_tree_snap {
                    Some(s) => s,
                    None => active_tree_snapshot_in_wtx(wtx, state.active_tree_id)?,
                };
                Ok((BftActionOutcome::Applied, tid, lc, root))
            }
            BftAction::AdvanceClock {
                epoch_timestamp, ..
            } => {
                state.epoch_id += 1;
                state.epoch_timestamp = *epoch_timestamp;
                guard.clock.epoch_timestamp = *epoch_timestamp;
                FedStorage::expire_unpaid_deposits_in_wtx(wtx, *epoch_timestamp)?;
                FedStorage::expire_unpaid_melts_in_wtx(wtx, *epoch_timestamp)?;
                ok_active(
                    wtx,
                    state.active_tree_id,
                    BftActionOutcome::ClockAdvanced {
                        epoch_timestamp: *epoch_timestamp,
                    },
                )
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
                ok_active(
                    wtx,
                    state.active_tree_id,
                    BftActionOutcome::TreeRotated {
                        new_active_tree_id: rotated,
                    },
                )
            }
            BftAction::PruneTree { tree_id, gov_cert } => {
                FedStorage::mark_gov_cert_used_in_wtx(
                    wtx,
                    &gov_cert.digest(),
                    committed_epoch_seq,
                )?;
                let (snap, leaf_count, final_root) =
                    self.prune_tree_in_wtx(wtx, state, *tree_id, Some(attestation_sigs))?;
                Ok((
                    BftActionOutcome::TreePruned(snap),
                    *tree_id,
                    leaf_count,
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
                ok_active(wtx, state.active_tree_id, BftActionOutcome::Applied)
            }
            BftAction::ResetCircuitBreaker { gov_cert } => {
                FedStorage::mark_gov_cert_used_in_wtx(
                    wtx,
                    &gov_cert.digest(),
                    committed_epoch_seq,
                )?;
                state.epoch_id += 1;
                guard.hot_signer.reset_circuit_breaker();
                ok_active(wtx, state.active_tree_id, BftActionOutcome::Applied)
            }
            BftAction::ResetFastConfs { gov_cert } => {
                FedStorage::mark_gov_cert_used_in_wtx(
                    wtx,
                    &gov_cert.digest(),
                    committed_epoch_seq,
                )?;
                state.epoch_id += 1;
                state.fast_confirmations_paused = false;
                ok_active(wtx, state.active_tree_id, BftActionOutcome::Applied)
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
}
