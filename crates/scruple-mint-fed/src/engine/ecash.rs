//! Mint, swap, and melt endpoints, pre-validation, idempotency, STARK & lock verification,
//! and canonical request hashing shared between single-host and distributed BFT paths.

use std::collections::BTreeSet;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;

use scruple_cash_core::{
    blake3_domain, compute_melt_bind_digest_with_refund, compute_mint_quote_attestation_digest_for,
    compute_spend_digest, compute_swap_bind_digest, parse_bech32m_for_network,
    validate_and_compute_mint_commitments, validate_non_negative_amount, validate_public_key_curve,
    validate_recovery_hint_ciphertext, verify_mint_claim_signature, FederationStatus, FeePolicy,
    GuardianSignature, Hash32, LockAuthorization, LockDescriptor, LockWitness, MeltQuote,
    MeltQuoteRequest, MeltRequest, MeltResponse, MeltState, MintLimits, MintQuote,
    MintQuoteRequest, MintQuoteState, MintRequest, MintResponse, NullifierState,
    RecoveryHintEnvelope, SwapRequest, SwapResponse, TreeState, BEARER_LOCK_HASH, DUST_FLOOR,
    MAX_SWAP_INPUTS, MAX_SWAP_OUTPUTS, MIN_SWAP_INPUTS,
};

use crate::bft::{StarkVerifier, SwapMeltStatement};
use crate::error::{FedError, FedResult};
use crate::rpc_client::ScrupleL1Rpc;
use crate::storage::{
    FedStorage, IdempotencyMatchKind, StoredDepositQuote, StoredEpochHeader, StoredFederationState,
    StoredMeltIdempotency, StoredMeltRecord, StoredSwapIdempotency,
};
use crate::vault::VaultTier;

use super::{
    active_tree_snapshot_in_wtx, commit_wtx, vault_tier_balances, write_indexed_hints_in_wtx,
    EngineMutable, FederationEngine,
};

impl<R: ScrupleL1Rpc, V: StarkVerifier> FederationEngine<R, V> {
    // -----------------------------------------------------------------------
    // 1. Minting endpoints (§6.2)
    // -----------------------------------------------------------------------

    /// `POST /v1/mint/quote/xsl`
    pub fn create_mint_quote(&self, req: MintQuoteRequest) -> FedResult<MintQuote> {
        validate_public_key_curve(&req.claim_pubkey)?;
        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let slot =
            self.prepare_new_mint_quote_slot(&mut guard, &mut state, req.amount_grains, true)?;
        let (required_confirmations, used_fast) =
            self.required_confirmations_for_new_quote(&state, req.amount_grains);
        let mq_digest = compute_mint_quote_attestation_digest_for(
            &self.federation_id,
            &slot.quote_id,
            &slot.address,
            req.amount_grains,
            slot.expiry_unix,
            Some(&req.claim_pubkey),
        );
        let guardian_sigs = self.sign_quorum_or_local(&mq_digest)?;
        let stored = Self::new_stored_deposit_quote(
            slot.quote_id,
            slot.tier,
            slot.derivation_index,
            slot.address,
            slot.addr_hash,
            req.amount_grains,
            required_confirmations,
            used_fast,
            slot.created_unix,
            slot.expiry_unix,
            slot.monitor_until_unix,
            Some(req.claim_pubkey),
            guardian_sigs,
        );

        let wtx = self.storage.begin_write()?;
        FedStorage::write_deposit_in_wtx(&wtx, &stored)?;
        FedStorage::write_fed_state(&wtx, &state)?;
        commit_wtx(wtx)?;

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
        let req_hash = hash_mint_request(&req);
        let mut state = self.load_state()?;
        let commitments = match self.validate_mint_request(&state, &req, req_hash, false)? {
            MintCheck::AlreadyIssued(resp) => return Ok(resp),
            MintCheck::Ready(c) => c,
        };

        let wtx = self.storage.begin_write()?;
        let (resp, _tree_id, leaf_count, new_root) =
            self.apply_mint_in_wtx(&wtx, &mut state, &req, req_hash, Some(commitments), None)?;
        self.write_epoch_and_prune_in_wtx(
            &wtx,
            &StoredEpochHeader {
                epoch_id: state.epoch_id,
                epoch_timestamp: state.epoch_timestamp,
                active_tree_id: state.active_tree_id,
                tree_id: req.tree_id,
                leaf_count,
                anchor_root: new_root,
                guardian_sigs: resp.guardian_sigs.clone(),
            },
        )?;
        FedStorage::write_fed_state(&wtx, &state)?;
        commit_wtx(wtx)?;

        Ok(resp)
    }

    // -----------------------------------------------------------------------
    // 2. Fast Idempotency Lookups & M1B Pre-Validation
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
        if quote.claim_pubkey.is_none() {
            // Pre-upgrade legacy quote that was ALREADY issued before owner-binding:
            // only return the cached response if the caller supplies the exact 256-bit
            // `note_id`/output preimage hash that originally issued it; otherwise fail closed
            // with 401 so probes cannot enumerate outputs.
            if quote.issued_request_hash == Some(req_hash) {
                if let Some(resp) = quote.issued_response {
                    return Ok(Some(resp));
                }
            }
            return Err(FedError::MintAuthFailed(format!(
                "mint quote {} is a pre-upgrade legacy quote without a bound claim_pubkey",
                req.quote_id
            )));
        }
        verify_mint_claim_auth(&self.federation_id, &quote, req, false)?;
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
        self.cached_swap_response_with_hash(req, hash_swap_request(req))
    }

    /// Classify an idempotency hash mismatch:
    /// - Reusing an existing `request_id` with altered parameters returns `4001 CONFLICT`.
    /// - Submitting a new `request_id` whose `nullifiers[0]` was already committed returns
    ///   `4002 NULLIFIER_ALREADY_SPENT` or `4003 NULLIFIER_PENDING` (or `4010 TREE_PRUNED`),
    ///   matching SIP-0002 error semantics regardless of nullifier position.
    fn classify_idempotency_conflict(
        &self,
        match_kind: IdempotencyMatchKind,
        in_tree_id: u32,
        nf0: &Hash32,
        conflict_msg: &'static str,
    ) -> FedError {
        if match_kind == IdempotencyMatchKind::Nullifier0 {
            if let Ok(states) = self.storage.check_nullifier_states(in_tree_id, &[*nf0]) {
                if let Some(st) = states.first() {
                    match st {
                        NullifierState::Spent => return FedError::NullifierAlreadySpent,
                        NullifierState::Pending => return FedError::NullifierPending,
                        NullifierState::Pruned => return FedError::PrunedTree(in_tree_id),
                        NullifierState::Unspent => {}
                    }
                }
            }
        }
        FedError::Conflict(conflict_msg.into())
    }

    pub(super) fn cached_swap_response_with_hash(
        &self,
        req: &SwapRequest,
        req_hash: Hash32,
    ) -> FedResult<Option<SwapResponse>> {
        if let Some((cached, match_kind)) = self.storage.load_swap_idempotency_with_match(
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
        )? {
            if cached.request_hash == req_hash {
                return Ok(Some(cached.response));
            }
            return Err(self.classify_idempotency_conflict(
                match_kind,
                req.in_tree_id,
                &req.nullifiers[0],
                "swap idempotency conflict: request_id already committed with different parameters",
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
        self.cached_melt_response_with_hash(req, hash_melt_request(req))
    }

    pub(super) fn cached_melt_response_with_hash(
        &self,
        req: &MeltRequest,
        req_hash: Hash32,
    ) -> FedResult<Option<MeltResponse>> {
        if let Some((cached, match_kind)) = self.storage.load_melt_idempotency_with_match(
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
            return Err(self.classify_idempotency_conflict(
                match_kind,
                req.in_tree_id,
                &req.nullifiers[0],
                "melt idempotency conflict: request_id already committed with different parameters",
            ));
        }
        Ok(None)
    }

    /// M1B: Cheap local DB pre-validation for `POST /v1/mint/xsl` run BEFORE forwarding to the
    /// BFT leader or acquiring `commit_lock`.
    pub fn pre_validate_mint(&self, req: &MintRequest) -> FedResult<()> {
        let state = self.load_state()?;
        let _ = self.validate_mint_request(&state, req, hash_mint_request(req), false)?;
        Ok(())
    }

    /// M1B: Cheap local DB pre-validation for `POST /v1/swap` run BEFORE off-lock STARK
    /// verification and BEFORE forwarding to BFT consensus.
    pub fn pre_validate_swap(&self, req: &SwapRequest) -> FedResult<()> {
        validate_swap_shape(req, &self.config.fees, &self.config.limits)?;
        validate_enabled_lock_witnesses(&req.lock_witnesses, self.config.enable_sha256_htlc)?;
        let state = self.load_state()?;
        self.validate_trees_and_anchor(
            state.active_tree_id,
            req.in_tree_id,
            req.out_tree_id,
            &req.anchor_root,
        )?;
        self.ensure_nullifiers_unspent_read(req.in_tree_id, &req.nullifiers)
    }

    /// M1B: Cheap local DB pre-validation for `POST /v1/melt/xsl` run BEFORE off-lock STARK
    /// verification and BEFORE forwarding to BFT consensus; rejects missing or `!= Unpaid` quotes
    /// immediately without ever entering STARK verification or BFT leader forwarding.
    pub fn pre_validate_melt(&self, req: &MeltRequest) -> FedResult<MeltQuote> {
        validate_melt_shape(req, &self.config.limits)?;
        if self
            .cached_melt_response_with_hash(req, hash_melt_request(req))?
            .is_some()
        {
            let rec = self
                .storage
                .load_melt(&req.quote_id)?
                .ok_or_else(|| FedError::NotFound(format!("melt quote {}", req.quote_id)))?;
            return Ok(melt_record_to_quote(&rec));
        }
        validate_melt_lock_witnesses(&req.lock_witnesses, self.config.enable_sha256_htlc, false)?;
        let state = self.load_state()?;
        let quote = self.load_unpaid_melt_for_ts(&req.quote_id, state.epoch_timestamp)?;
        self.validate_trees_and_anchor(
            state.active_tree_id,
            req.in_tree_id,
            req.out_tree_id,
            &req.anchor_root,
        )?;
        self.ensure_nullifiers_unspent_read(req.in_tree_id, &req.nullifiers)?;
        Ok(melt_record_to_quote(&quote))
    }

    // -----------------------------------------------------------------------
    // 3. Swapping / Spending endpoint (§6.3, confidential & cross-tree)
    // -----------------------------------------------------------------------

    /// `POST /v1/swap`
    pub fn swap(&self, req: SwapRequest) -> FedResult<SwapResponse> {
        validate_swap_shape(&req, &self.config.fees, &self.config.limits)?;
        let req_hash = hash_swap_request(&req);

        // 1. Idempotency check BEFORE rejecting spent nullifiers (SIP-0002 §6.3).
        if let Some(resp) = self.cached_swap_response_with_hash(&req, req_hash)? {
            return Ok(resp);
        }

        // 2. Validate trees & anchor_root snapshot + off-lock bind_digest & STARK verification.
        let snapshot_state = self.load_state()?;
        self.validate_trees_and_anchor(
            snapshot_state.active_tree_id,
            req.in_tree_id,
            req.out_tree_id,
            &req.anchor_root,
        )?;
        self.verify_swap_stark_off_lock(&req)?;

        // 3. Acquire BFT critical-section lock and commit atomically.
        let _guard = self.inner.lock().unwrap();

        // Re-check idempotency under lock in case of concurrent retry race.
        if let Some(resp) = self.cached_swap_response_with_hash(&req, req_hash)? {
            return Ok(resp);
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
            self.config.enable_sha256_htlc,
        )?;

        let wtx = self.storage.begin_write()?;
        // C6: Re-verify in_tree_id is NOT Pruned and anchor_root is still valid under lock + wtx!
        Self::validate_in_tree_and_anchor_in_wtx(&wtx, req.in_tree_id, &req.anchor_root)?;

        let (resp, _out_tree_id, leaf_count, new_root) =
            self.apply_swap_in_wtx(&wtx, &mut state, &req, req_hash, None)?;
        self.write_epoch_and_prune_in_wtx(
            &wtx,
            &StoredEpochHeader {
                epoch_id: state.epoch_id,
                epoch_timestamp: state.epoch_timestamp,
                active_tree_id: state.active_tree_id,
                tree_id: req.out_tree_id,
                leaf_count,
                anchor_root: new_root,
                guardian_sigs: resp.guardian_sigs.clone(),
            },
        )?;
        FedStorage::write_fed_state(&wtx, &state)?;
        commit_wtx(wtx)?;

        Ok(resp)
    }

    // -----------------------------------------------------------------------
    // 4. Melting endpoints (§6.4, Confirmation-Gated Atomic State Machine)
    // -----------------------------------------------------------------------

    /// `POST /v1/melt/quote/xsl`
    pub fn create_melt_quote(&self, req: MeltQuoteRequest) -> FedResult<MeltQuote> {
        let _guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let (addr_ver, addr_hash, fee_reserve_grains) =
            self.validate_melt_quote_request(&state, &req, true)?;

        let seq = state.next_quote_seq;
        state.next_quote_seq += 1;
        let quote_id = format!("mlq_{seq:016x}");
        let expiry_unix = state
            .epoch_timestamp
            .saturating_add(self.config.melt_quote_ttl_secs);

        let record = self.new_stored_melt_record(
            quote_id,
            req.address,
            addr_ver,
            addr_hash,
            req.amount_grains,
            fee_reserve_grains,
            req.speed,
            state.epoch_timestamp,
            expiry_unix,
            &state,
        );

        let wtx = self.storage.begin_write()?;
        FedStorage::write_melt_in_wtx(&wtx, &record)?;
        FedStorage::write_fed_state(&wtx, &state)?;
        commit_wtx(wtx)?;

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
        if let Some(resp) = self.cached_melt_response_with_hash(&req, req_hash)? {
            return Ok(resp);
        }
        validate_melt_lock_witnesses(&req.lock_witnesses, self.config.enable_sha256_htlc, false)?;

        // 2. Load quote, validate trees/anchor snapshot, and verify bind_digest + STARK off-lock.
        let snapshot_state = self.load_state()?;
        let quote_snap =
            self.load_unpaid_melt_for_ts(&req.quote_id, snapshot_state.epoch_timestamp)?;
        self.validate_trees_and_anchor(
            snapshot_state.active_tree_id,
            req.in_tree_id,
            req.out_tree_id,
            &req.anchor_root,
        )?;
        let melt_amount = self.verify_melt_stark_off_lock(&req, &quote_snap)?;

        // 3. Acquire BFT lock and atomically transition UNPAID -> PENDING | AWAITING_REFILL.
        let _guard = self.inner.lock().unwrap();
        if let Some(resp) = self.cached_melt_response_with_hash(&req, req_hash)? {
            return Ok(resp);
        }

        let mut state = self.load_state()?;
        let quote = self.load_unpaid_melt_for_ts(&req.quote_id, state.epoch_timestamp)?;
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
            self.config.enable_sha256_htlc,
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

        let wtx = self.storage.begin_write()?;
        // C6: Re-verify in_tree_id is NOT Pruned and anchor_root is still valid under lock + wtx!
        Self::validate_in_tree_and_anchor_in_wtx(&wtx, req.in_tree_id, &req.anchor_root)?;

        let (resp, active_tree_id, leaf_count, anchor_root) =
            self.apply_melt_in_wtx(&wtx, &mut state, &req, req_hash, next_state, None)?;
        self.write_epoch_and_prune_in_wtx(
            &wtx,
            &StoredEpochHeader {
                epoch_id: state.epoch_id,
                epoch_timestamp: state.epoch_timestamp,
                active_tree_id: state.active_tree_id,
                tree_id: active_tree_id,
                leaf_count,
                anchor_root,
                guardian_sigs: resp.guardian_sigs.clone(),
            },
        )?;
        FedStorage::write_fed_state(&wtx, &state)?;
        commit_wtx(wtx)?;

        Ok(resp)
    }

    // -----------------------------------------------------------------------
    // 5. Shared Validation, STARK, & Write-Tx Transition Helpers
    // -----------------------------------------------------------------------

    pub(super) fn prepare_new_mint_quote_slot(
        &self,
        guard: &mut EngineMutable,
        state: &mut StoredFederationState,
        amount_grains: u64,
        advance_counters: bool,
    ) -> FedResult<NewMintQuoteSlot> {
        self.validate_mint_quote_request(state, amount_grains, true)?;
        let utxos = self.storage.list_vault_utxos()?;
        let (_, hot_balance) = vault_tier_balances(&utxos);
        let tier = guard.vault_keys.select_deposit_tier(
            hot_balance,
            amount_grains,
            &self.config.hot_signer_policy,
            state.next_cold_index.max(1),
        )?;
        let derivation_index = match tier {
            VaultTier::ColdReserve => {
                let idx = state.next_cold_index.max(1);
                if advance_counters {
                    state.next_cold_index = idx.saturating_add(1);
                }
                idx
            }
            VaultTier::HotPayoutPool => {
                let idx = state.next_hot_index.max(1);
                if advance_counters {
                    state.next_hot_index = idx.saturating_add(1);
                }
                idx
            }
        };
        let derived = guard.vault_keys.derive_address(tier, derivation_index)?;
        if self
            .storage
            .has_deposit_with_addr_hash(&derived.addr_hash)?
        {
            return Err(FedError::Conflict(format!(
                "vault address {} at ({tier:?}, {derivation_index}) already assigned to a deposit quote",
                derived.address
            )));
        }
        if advance_counters {
            state.next_quote_seq = state.next_quote_seq.saturating_add(1);
        }
        let quote_id = loop {
            let mut quote_id_bytes = [0u8; 16];
            OsRng.fill_bytes(&mut quote_id_bytes);
            let candidate = format!("mq_{}", hex::encode(quote_id_bytes));
            if self.storage.load_deposit(&candidate)?.is_none() {
                break candidate;
            }
        };
        let created_unix = state.epoch_timestamp;
        let expiry_unix = created_unix.saturating_add(self.config.mint_quote_ttl_secs);
        let monitor_until_unix =
            expiry_unix.saturating_add(self.config.l1_policy.late_deposit_monitor_secs);
        Ok(NewMintQuoteSlot {
            quote_id,
            tier,
            derivation_index,
            address: derived.address,
            addr_hash: derived.addr_hash,
            created_unix,
            expiry_unix,
            monitor_until_unix,
        })
    }

    pub(super) fn validate_mint_quote_request(
        &self,
        state: &StoredFederationState,
        amount_grains: u64,
        check_cap: bool,
    ) -> FedResult<()> {
        if state.status == FederationStatus::Migrating {
            return Err(FedError::FederationMigrating);
        }
        if amount_grains < self.config.limits.min_mint_grains
            || amount_grains > self.config.limits.max_mint_grains
        {
            return Err(FedError::InvalidRequest(format!(
                "mint amount {amount_grains} outside bounds {}..={}",
                self.config.limits.min_mint_grains, self.config.limits.max_mint_grains
            )));
        }
        if check_cap && self.config.max_active_unpaid_mint_quotes > 0 {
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
        if check_cap {
            if let Some(max_total) = self.config.limits.max_total_deposits_grains {
                let outstanding_ecash = state
                    .total_minted_grains
                    .saturating_sub(state.total_confirmed_melted_grains)
                    .saturating_sub(state.total_swap_fees_grains);
                let (paid_unissued, open_unpaid) = self
                    .storage
                    .sum_pending_deposit_obligations(state.epoch_timestamp)?;
                let projected = outstanding_ecash
                    .saturating_add(paid_unissued)
                    .saturating_add(open_unpaid)
                    .saturating_add(amount_grains);
                if projected > max_total {
                    return Err(FedError::PolicyViolation(format!(
                        "total deposit cap reached: projected {projected} grains (outstanding {outstanding_ecash} + paid_unissued {paid_unissued} + open_unpaid {open_unpaid} + requested {amount_grains}) exceeds max_total_deposits_grains {max_total}"
                    )));
                }
            }
        }
        Ok(())
    }

    pub(super) fn validate_melt_quote_request(
        &self,
        state: &StoredFederationState,
        req: &MeltQuoteRequest,
        check_cap: bool,
    ) -> FedResult<(u8, Hash32, u64)> {
        let (addr_ver, addr_hash) = parse_bech32m_for_network(&req.address, self.config.network)?;
        let min_melt = self.config.limits.min_melt_grains.max(DUST_FLOOR);
        if req.amount_grains < min_melt || req.amount_grains > self.config.limits.max_melt_grains {
            return Err(FedError::InvalidRequest(format!(
                "melt amount {} outside bounds {min_melt}..={}",
                req.amount_grains, self.config.limits.max_melt_grains
            )));
        }
        if check_cap && self.config.max_active_unpaid_melt_quotes > 0 {
            let active_unpaid = self
                .storage
                .count_active_unpaid_melts(state.epoch_timestamp)?;
            if active_unpaid >= self.config.max_active_unpaid_melt_quotes {
                return Err(FedError::PolicyViolation(format!(
                    "active unpaid melt quote cap reached ({active_unpaid}/{})",
                    self.config.max_active_unpaid_melt_quotes
                )));
            }
            let per_addr_cap = self
                .config
                .max_active_unpaid_melt_quotes
                .min(super::DEFAULT_MAX_ACTIVE_UNPAID_MELT_QUOTES_PER_ADDR);
            let active_for_addr = self
                .storage
                .count_active_unpaid_melts_for_addr(state.epoch_timestamp, &addr_hash)?;
            if active_for_addr >= per_addr_cap {
                return Err(FedError::PolicyViolation(format!(
                    "active unpaid melt quote per-address cap reached ({active_for_addr}/{per_addr_cap})"
                )));
            }
        }
        let fee_reserve = self.melt_fee_reserve_for_speed(req.speed);
        Ok((addr_ver, addr_hash, fee_reserve))
    }

    pub(super) fn validate_mint_request(
        &self,
        state: &StoredFederationState,
        req: &MintRequest,
        req_hash: Hash32,
        allow_legacy_replay: bool,
    ) -> FedResult<MintCheck> {
        let quote = self
            .storage
            .load_deposit(&req.quote_id)?
            .ok_or_else(|| FedError::NotFound(format!("mint quote {}", req.quote_id)))?;
        if quote.state == MintQuoteState::Issued {
            if quote.claim_pubkey.is_none() {
                if quote.issued_request_hash == Some(req_hash) {
                    if let Some(resp) = quote.issued_response {
                        return Ok(MintCheck::AlreadyIssued(resp));
                    }
                }
                if !allow_legacy_replay {
                    return Err(FedError::MintAuthFailed(format!(
                        "mint quote {} is a pre-upgrade legacy quote without a bound claim_pubkey",
                        req.quote_id
                    )));
                }
            } else {
                verify_mint_claim_auth(&self.federation_id, &quote, req, allow_legacy_replay)?;
                if quote.issued_request_hash == Some(req_hash) {
                    if let Some(resp) = quote.issued_response {
                        return Ok(MintCheck::AlreadyIssued(resp));
                    }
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
        verify_mint_claim_auth(&self.federation_id, &quote, req, allow_legacy_replay)?;
        if req.tree_id != state.active_tree_id {
            return Err(FedError::InvalidRequest(format!(
                "mint tree_id {} != active_tree_id {}",
                req.tree_id, state.active_tree_id
            )));
        }
        let commitments = validate_and_compute_mint_commitments(
            &self.federation_id,
            req.tree_id,
            quote.credited_grains,
            &req.outputs,
        )?;
        Ok(MintCheck::Ready(commitments))
    }

    pub(super) fn load_unpaid_melt_for_ts(
        &self,
        quote_id: &str,
        now_ts: u64,
    ) -> FedResult<StoredMeltRecord> {
        let quote = self
            .storage
            .load_melt(quote_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt quote {quote_id}")))?;
        if quote.state == MeltState::Expired {
            return Err(FedError::QuoteExpired);
        }
        if quote.state != MeltState::Unpaid {
            return Err(FedError::Conflict(format!(
                "melt quote {quote_id} already in state {:?}",
                quote.state
            )));
        }
        if now_ts > quote.expiry_unix {
            return Err(FedError::QuoteExpired);
        }
        Ok(quote)
    }

    pub(super) fn validate_trees_and_anchor(
        &self,
        active_tree_id: u32,
        in_tree_id: u32,
        out_tree_id: u32,
        anchor_root: &Hash32,
    ) -> FedResult<()> {
        if out_tree_id != active_tree_id {
            return Err(FedError::InvalidRequest(format!(
                "out_tree_id {out_tree_id} != active_tree_id {active_tree_id}"
            )));
        }
        let in_meta = self
            .storage
            .load_tree_meta(in_tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("in_tree_id {in_tree_id}")))?;
        if in_meta.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(in_tree_id));
        }
        if !in_meta.is_valid_anchor_root(anchor_root) {
            return Err(FedError::InvalidAnchorRoot(in_tree_id));
        }
        Ok(())
    }

    pub(super) fn validate_in_tree_and_anchor_in_wtx(
        wtx: &redb::WriteTransaction,
        in_tree_id: u32,
        anchor_root: &Hash32,
    ) -> FedResult<()> {
        let in_meta = FedStorage::load_tree_meta_in_wtx(wtx, in_tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("in_tree_id {in_tree_id}")))?;
        if in_meta.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(in_tree_id));
        }
        if !in_meta.is_valid_anchor_root(anchor_root) {
            return Err(FedError::InvalidAnchorRoot(in_tree_id));
        }
        Ok(())
    }

    pub(super) fn ensure_nullifiers_unspent_read(
        &self,
        in_tree_id: u32,
        nullifiers: &[Hash32],
    ) -> FedResult<()> {
        let states = self
            .storage
            .check_nullifier_states(in_tree_id, nullifiers)?;
        for st in states {
            match st {
                NullifierState::Unspent => {}
                NullifierState::Spent => return Err(FedError::NullifierAlreadySpent),
                NullifierState::Pending => return Err(FedError::NullifierPending),
                NullifierState::Pruned => return Err(FedError::PrunedTree(in_tree_id)),
            }
        }
        Ok(())
    }

    pub(super) fn verify_swap_stark_off_lock(&self, req: &SwapRequest) -> FedResult<()> {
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
        self.verifier.verify_swap_melt(&statement, &proof_bytes)
    }

    pub(super) fn verify_melt_stark_off_lock(
        &self,
        req: &MeltRequest,
        quote: &StoredMeltRecord,
    ) -> FedResult<u64> {
        let refund_note_id = req.refund_note_id.unwrap_or([0u8; 32]);
        let refund_lock_hash = req.refund_lock_hash.unwrap_or(BEARER_LOCK_HASH);
        let expected_bind = compute_melt_bind_digest_with_refund(
            &req.request_id,
            &req.quote_id,
            quote.recipient_addr_version,
            &quote.recipient_addr_hash,
            quote.payout_amount_grains,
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
        let melt_amount = quote
            .payout_amount_grains
            .checked_add(quote.fee_reserve_grains)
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
        Ok(melt_amount)
    }

    /// Shared ACID mint transition used by BOTH single-host `mint()` (`provided_sigs == None`)
    /// and BFT `apply_bft_action_in_wtx::Mint` (`provided_sigs == Some(...)`).
    pub(super) fn apply_mint_in_wtx(
        &self,
        wtx: &redb::WriteTransaction,
        state: &mut StoredFederationState,
        req: &MintRequest,
        req_hash: Hash32,
        precomputed_commitments: Option<Vec<Hash32>>,
        provided_sigs: Option<&[GuardianSignature]>,
    ) -> FedResult<(MintResponse, u32, u32, Hash32)> {
        let mut quote = FedStorage::load_deposit_in_wtx(wtx, &req.quote_id)?
            .ok_or_else(|| FedError::NotFound(format!("mint quote {}", req.quote_id)))?;
        if quote.state == MintQuoteState::Issued && quote.issued_request_hash == Some(req_hash) {
            if let Some(resp) = quote.issued_response {
                state.epoch_id += 1;
                let (tid, lc, root) = active_tree_snapshot_in_wtx(wtx, state.active_tree_id)?;
                return Ok((resp, tid, lc, root));
            }
        }
        let commitments = match precomputed_commitments {
            Some(c) => c,
            None => validate_and_compute_mint_commitments(
                &self.federation_id,
                req.tree_id,
                quote.credited_grains,
                &req.outputs,
            )?,
        };
        let (leaf_indices, tree_meta) =
            FedStorage::append_commitments_in_wtx(wtx, req.tree_id, &commitments)?;
        let hints_to_store: Vec<(u32, RecoveryHintEnvelope)> = leaf_indices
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

        let guardian_sigs = self.attest_or_use_sigs(
            state,
            req.tree_id,
            tree_meta.leaf_count,
            tree_meta.current_root,
            provided_sigs,
        )?;
        let resp = MintResponse {
            quote_id: req.quote_id.clone(),
            tree_id: req.tree_id,
            leaf_indices,
            new_root: tree_meta.current_root,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            guardian_sigs,
        };

        quote.state = MintQuoteState::Issued;
        quote.issued_request_hash = Some(req_hash);
        quote.issued_response = Some(resp.clone());
        FedStorage::write_deposit_in_wtx(wtx, &quote)?;
        self.maybe_rotate_tree_in_wtx(wtx, state, &tree_meta, false)?;
        Ok((
            resp,
            req.tree_id,
            tree_meta.leaf_count,
            tree_meta.current_root,
        ))
    }

    /// Shared ACID swap transition used by BOTH single-host `swap()` (`provided_sigs == None`)
    /// and BFT `apply_bft_action_in_wtx::Swap` (`provided_sigs == Some(...)`).
    pub(super) fn apply_swap_in_wtx(
        &self,
        wtx: &redb::WriteTransaction,
        state: &mut StoredFederationState,
        req: &SwapRequest,
        req_hash: Hash32,
        provided_sigs: Option<&[GuardianSignature]>,
    ) -> FedResult<(SwapResponse, u32, u32, Hash32)> {
        if let Some(cached) = FedStorage::load_swap_idempotency_in_wtx(
            wtx,
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
        )? {
            if cached.request_hash == req_hash {
                state.epoch_id += 1;
                let (tid, lc, root) = active_tree_snapshot_in_wtx(wtx, state.active_tree_id)?;
                return Ok((cached.response, tid, lc, root));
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
        let claimed_preimages = extract_claimed_htlc_preimages(
            &req.nullifiers,
            &req.in_lock_hashes,
            &req.lock_witnesses,
        );
        FedStorage::record_htlc_preimages_in_wtx(wtx, req.in_tree_id, &claimed_preimages)?;
        let (leaf_indices, out_meta) = if req.out_commitments.is_empty() {
            let meta = FedStorage::load_tree_meta_in_wtx(wtx, req.out_tree_id)?
                .ok_or_else(|| FedError::NotFound(format!("tree {}", req.out_tree_id)))?;
            (Vec::new(), meta)
        } else {
            FedStorage::append_commitments_in_wtx(wtx, req.out_tree_id, &req.out_commitments)?
        };
        write_indexed_hints_in_wtx(wtx, req.out_tree_id, &leaf_indices, &req.recovery_hints)?;

        state.total_swap_fees_grains = state.total_swap_fees_grains.saturating_add(req.fee);
        state.fee_reserve_grains = state.fee_reserve_grains.saturating_add(req.fee);

        let guardian_sigs = self.attest_or_use_sigs(
            state,
            req.out_tree_id,
            out_meta.leaf_count,
            out_meta.current_root,
            provided_sigs,
        )?;
        let resp = SwapResponse {
            request_id: req.request_id.clone(),
            out_tree_id: req.out_tree_id,
            leaf_indices,
            new_root: out_meta.current_root,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            guardian_sigs,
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
            resp,
            req.out_tree_id,
            out_meta.leaf_count,
            out_meta.current_root,
        ))
    }

    /// Shared ACID melt submit transition used by BOTH single-host `melt()` (`provided_sigs == None`)
    /// and BFT `apply_bft_action_in_wtx::Melt` (`provided_sigs == Some(...)`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_melt_in_wtx(
        &self,
        wtx: &redb::WriteTransaction,
        state: &mut StoredFederationState,
        req: &MeltRequest,
        req_hash: Hash32,
        next_state: MeltState,
        provided_sigs: Option<&[GuardianSignature]>,
    ) -> FedResult<(MeltResponse, u32, u32, Hash32)> {
        if let Some(cached) = self.storage.load_melt_idempotency(
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
        )? {
            if cached.request_hash == req_hash {
                let rec = FedStorage::load_melt_in_wtx(wtx, &cached.quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt quote {}", cached.quote_id)))?;
                state.epoch_id += 1;
                let (tid, lc, root) = active_tree_snapshot_in_wtx(wtx, state.active_tree_id)?;
                return Ok((
                    melt_record_to_response(&rec, &req.request_id),
                    tid,
                    lc,
                    root,
                ));
            }
        }
        let mut quote = FedStorage::load_melt_in_wtx(wtx, &req.quote_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt quote {}", req.quote_id)))?;
        let active_meta = FedStorage::load_tree_meta_in_wtx(wtx, state.active_tree_id)?
            .ok_or_else(|| FedError::Storage("missing active tree meta".into()))?;
        FedStorage::ensure_nullifiers_unspent_in_wtx(wtx, req.in_tree_id, &req.nullifiers)?;
        // Lock nullifiers strictly in PENDING_NULLIFIERS_TABLE (NOT SPENT!).
        FedStorage::lock_nullifiers_pending_in_wtx(
            wtx,
            req.in_tree_id,
            &req.nullifiers,
            &quote.quote_id,
        )?;
        state.epoch_id += 1;
        let anchor_root = active_meta.final_root.unwrap_or(active_meta.current_root);
        let guardian_sigs = self.attest_or_use_sigs(
            state,
            state.active_tree_id,
            active_meta.leaf_count,
            anchor_root,
            provided_sigs,
        )?;

        let refund_note_id = req.refund_note_id.unwrap_or([0u8; 32]);
        let refund_lock_hash = req.refund_lock_hash.unwrap_or(BEARER_LOCK_HASH);
        let has_refund_note = refund_note_id != [0u8; 32];
        quote.request_id = Some(req.request_id.clone());
        quote.state = next_state;
        quote.in_tree_id = Some(req.in_tree_id);
        quote.out_tree_id = Some(req.out_tree_id);
        quote.nullifiers = req.nullifiers.clone();
        quote.pending_out_commitments = req.out_commitments.clone();
        quote.pending_hints = req.recovery_hints.clone();
        quote.fee_grains = req.fee;
        quote.bind_digest = req.bind_digest;
        quote.refund_note_id = has_refund_note.then_some(refund_note_id);
        quote.refund_lock_hash = has_refund_note.then_some(refund_lock_hash);
        quote.refund_recovery_hint = if has_refund_note {
            req.refund_recovery_hint.clone()
        } else {
            None
        };
        quote.claimed_htlc_preimages = extract_claimed_htlc_preimages(
            &req.nullifiers,
            &req.in_lock_hashes,
            &req.lock_witnesses,
        );
        quote.last_epoch_id = state.epoch_id;
        quote.last_epoch_timestamp = state.epoch_timestamp;
        quote.guardian_sigs = guardian_sigs;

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
        Ok((
            melt_record_to_response(&quote, &req.request_id),
            state.active_tree_id,
            active_meta.leaf_count,
            anchor_root,
        ))
    }
}

pub(super) struct NewMintQuoteSlot {
    pub(super) quote_id: String,
    pub(super) tier: VaultTier,
    pub(super) derivation_index: u32,
    pub(super) address: String,
    pub(super) addr_hash: Hash32,
    pub(super) created_unix: u64,
    pub(super) expiry_unix: u64,
    pub(super) monitor_until_unix: u64,
}

pub(super) enum MintCheck {
    AlreadyIssued(MintResponse),
    Ready(Vec<Hash32>),
}

pub(super) fn melt_record_to_quote(rec: &StoredMeltRecord) -> MeltQuote {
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

pub(super) fn melt_record_to_response(rec: &StoredMeltRecord, request_id: &str) -> MeltResponse {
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

pub(super) fn decode_stark_proof(b64: &str, max_bytes: usize) -> FedResult<Vec<u8>> {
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

#[allow(clippy::too_many_arguments)]
fn validate_spend_shape(
    kind: &str,
    request_id: &str,
    nullifiers: &[Hash32],
    out_commitments: &[Hash32],
    in_lock_hashes: &[Hash32],
    recovery_hints_len: usize,
    fee: u64,
    stark_proof_b64: &str,
    limits: &MintLimits,
) -> FedResult<()> {
    if request_id.trim().is_empty() || request_id.len() > 128 {
        return Err(FedError::InvalidRequest(
            "request_id must be 1..=128 bytes".into(),
        ));
    }
    if nullifiers.len() < MIN_SWAP_INPUTS || nullifiers.len() > MAX_SWAP_INPUTS {
        return Err(FedError::InvalidRequest(format!(
            "nullifier count {} out of range {MIN_SWAP_INPUTS}..={MAX_SWAP_INPUTS}",
            nullifiers.len()
        )));
    }
    if out_commitments.len() > MAX_SWAP_OUTPUTS {
        return Err(FedError::InvalidRequest(format!(
            "out_commitments count {} exceeds max {MAX_SWAP_OUTPUTS}",
            out_commitments.len()
        )));
    }
    if in_lock_hashes.len() != nullifiers.len() {
        return Err(FedError::InvalidRequest(
            "in_lock_hashes length must equal nullifiers length".into(),
        ));
    }
    if recovery_hints_len > out_commitments.len() {
        return Err(FedError::InvalidRequest(
            "recovery_hints count cannot exceed out_commitments count".into(),
        ));
    }
    let mut seen_nf = BTreeSet::new();
    for nf in nullifiers {
        if !seen_nf.insert(*nf) {
            return Err(FedError::InvalidRequest(format!(
                "duplicate nullifier within {kind} request"
            )));
        }
    }
    let mut seen_cm = BTreeSet::new();
    for cm in out_commitments {
        if !seen_cm.insert(*cm) {
            return Err(FedError::InvalidRequest(format!(
                "duplicate out_commitment within {kind} request"
            )));
        }
    }
    validate_non_negative_amount(fee)?;
    if stark_proof_b64.len() > (limits.max_stark_proof_bytes * 4).div_ceil(3) + 8 {
        return Err(FedError::InvalidRequest(
            "STARK proof exceeds max_stark_proof_bytes".into(),
        ));
    }
    Ok(())
}

pub(super) fn validate_swap_shape(
    req: &SwapRequest,
    fees: &FeePolicy,
    limits: &MintLimits,
) -> FedResult<()> {
    validate_spend_shape(
        "swap",
        &req.request_id,
        &req.nullifiers,
        &req.out_commitments,
        &req.in_lock_hashes,
        req.recovery_hints.len(),
        req.fee,
        &req.stark_proof_b64,
        limits,
    )?;
    for hint in &req.recovery_hints {
        validate_recovery_hint_ciphertext(&hint.ciphertext)?;
    }
    // H6: Enforce exact swap fee match so a Byzantine guardian cannot trick wallets into
    // burning user funds as excessive swap fees into `fee_reserve_grains`.
    if req.fee != fees.swap_fee_grains {
        return Err(FedError::InvalidRequest(format!(
            "swap fee {} does not match required swap_fee_grains {}",
            req.fee, fees.swap_fee_grains
        )));
    }
    Ok(())
}

pub(super) fn validate_melt_shape(req: &MeltRequest, limits: &MintLimits) -> FedResult<()> {
    validate_spend_shape(
        "melt",
        &req.request_id,
        &req.nullifiers,
        &req.out_commitments,
        &req.in_lock_hashes,
        req.recovery_hints.len(),
        req.fee,
        &req.stark_proof_b64,
        limits,
    )?;
    for hint in &req.recovery_hints {
        validate_recovery_hint_ciphertext(&hint.ciphertext)?;
    }
    if let Some(refund_hint) = &req.refund_recovery_hint {
        validate_recovery_hint_ciphertext(&refund_hint.ciphertext)?;
    }
    Ok(())
}

pub(super) fn validate_enabled_lock_witnesses(
    lock_witnesses: &[LockAuthorization],
    allow_sha256_htlc: bool,
) -> FedResult<()> {
    if !allow_sha256_htlc {
        for auth in lock_witnesses {
            if matches!(auth.descriptor, LockDescriptor::HtlcSha256(_))
                || matches!(auth.witness, LockWitness::HtlcSha256(_))
            {
                return Err(FedError::LockVerificationFailed(format!(
                    "input {}: SHA-256 HTLC locks (tag 0x03) are disabled on this federation",
                    auth.input_index
                )));
            }
        }
    }
    Ok(())
}

/// Validate melt lock witnesses per SIP-0002 §6.4: in addition to enabled lock-tag checks, live
/// `/v1/melt/xsl` requests MUST NOT spend HTLC inputs via the `Claim` witness path (`0x02` or
/// `0x03`). HTLC claimants MUST claim via instant `/v1/swap` first so preimage disclosure is
/// immediately atomic at BFT finality rather than delayed or reversed by the melt `PENDING` window.
pub(super) fn validate_melt_lock_witnesses(
    lock_witnesses: &[LockAuthorization],
    allow_sha256_htlc: bool,
    is_replay: bool,
) -> FedResult<()> {
    validate_enabled_lock_witnesses(lock_witnesses, allow_sha256_htlc)?;
    if !is_replay {
        for auth in lock_witnesses {
            if auth.is_htlc_claim() {
                return Err(FedError::LockVerificationFailed(format!(
                    "input {}: HTLC claim witnesses must be spent via /v1/swap before melting to preserve atomic preimage disclosure",
                    auth.input_index
                )));
            }
        }
    }
    Ok(())
}

/// Extract verified `(nullifier, preimage)` pairs for locked HTLC inputs using the exact same
/// `in_lock_hashes` + first-matching `input_index` lookup as `verify_input_locks`, ensuring
/// unverified extra entries on bearer inputs or duplicate `input_index` records can never inject
/// or overwrite entries in `HTLC_PREIMAGES_TABLE`.
pub(crate) fn extract_claimed_htlc_preimages(
    nullifiers: &[Hash32],
    in_lock_hashes: &[Hash32],
    lock_witnesses: &[LockAuthorization],
) -> Vec<(Hash32, Hash32)> {
    let mut out = Vec::new();
    for (idx, lock_hash) in in_lock_hashes.iter().enumerate() {
        if *lock_hash == BEARER_LOCK_HASH {
            continue;
        }
        let Some(&nf) = nullifiers.get(idx) else {
            continue;
        };
        if let Some(preimage) = lock_witnesses
            .iter()
            .find(|w| w.input_index == idx)
            .and_then(LockAuthorization::claimed_htlc_preimage)
        {
            out.push((nf, preimage));
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_input_locks(
    federation_id: &Hash32,
    in_tree_id: u32,
    out_tree_id: u32,
    nullifiers: &[Hash32],
    out_commitments: &[Hash32],
    in_lock_hashes: &[Hash32],
    melt_amount: u64,
    fee: u64,
    bind_digest: &Hash32,
    lock_witnesses: &[LockAuthorization],
    epoch_timestamp: u64,
    allow_sha256_htlc: bool,
) -> FedResult<()> {
    validate_enabled_lock_witnesses(lock_witnesses, allow_sha256_htlc)?;
    if !in_lock_hashes.iter().any(|h| *h != BEARER_LOCK_HASH) {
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

fn encode_optional_hint(buf: &mut Vec<u8>, hint: Option<&RecoveryHintEnvelope>) {
    if let Some(h) = hint {
        buf.push(1);
        buf.extend_from_slice(&h.tag);
        buf.extend_from_slice(&(h.ciphertext.len() as u32).to_le_bytes());
        buf.extend_from_slice(&h.ciphertext);
    } else {
        buf.push(0);
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_spend_common(
    buf: &mut Vec<u8>,
    in_tree_id: u32,
    out_tree_id: u32,
    nullifiers: &[Hash32],
    out_commitments: &[Hash32],
    in_lock_hashes: &[Hash32],
    fee: u64,
    bind_digest: &Hash32,
) {
    buf.extend_from_slice(&in_tree_id.to_le_bytes());
    buf.extend_from_slice(&out_tree_id.to_le_bytes());
    for slice in [nullifiers, out_commitments, in_lock_hashes] {
        buf.extend_from_slice(&(slice.len() as u32).to_le_bytes());
        for h in slice {
            buf.extend_from_slice(h);
        }
    }
    buf.extend_from_slice(&fee.to_le_bytes());
    buf.extend_from_slice(bind_digest);
}

pub(super) fn verify_mint_claim_auth(
    fed_id: &Hash32,
    quote: &StoredDepositQuote,
    req: &MintRequest,
    allow_legacy_replay: bool,
) -> FedResult<()> {
    let Some(claim_pk) = quote.claim_pubkey else {
        if allow_legacy_replay {
            return Ok(());
        }
        return Err(FedError::MintAuthFailed(format!(
            "mint quote {} is a pre-upgrade legacy quote without a bound claim_pubkey and cannot be minted; contact federation operators for migration/recovery",
            req.quote_id
        )));
    };
    let sig = req.claim_sig.as_ref().ok_or_else(|| {
        FedError::MintAuthFailed(format!(
            "missing SQIsign claim_sig for mint quote {}",
            req.quote_id
        ))
    })?;
    verify_mint_claim_signature(
        &claim_pk,
        fed_id,
        &req.quote_id,
        req.tree_id,
        quote.credited_grains,
        &req.outputs,
        sig,
    )
    .map_err(|e| {
        FedError::MintAuthFailed(format!(
            "invalid SQIsign claim_sig for mint quote {}: {e}",
            req.quote_id
        ))
    })
}

pub(super) fn hash_mint_request(req: &MintRequest) -> Hash32 {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(&(req.quote_id.len() as u32).to_le_bytes());
    buf.extend_from_slice(req.quote_id.as_bytes());
    buf.extend_from_slice(&req.tree_id.to_le_bytes());
    buf.extend_from_slice(&(req.outputs.len() as u32).to_le_bytes());
    for o in &req.outputs {
        buf.extend_from_slice(&o.amount.to_le_bytes());
        buf.extend_from_slice(&o.lock_hash);
        buf.extend_from_slice(&o.note_id);
        encode_optional_hint(&mut buf, o.recovery_hint.as_ref());
    }
    blake3_domain(b"scruple-ecash-mintreq-v1", &buf)
}

pub(super) fn hash_swap_request(req: &SwapRequest) -> Hash32 {
    let mut buf = Vec::with_capacity(256);
    encode_spend_common(
        &mut buf,
        req.in_tree_id,
        req.out_tree_id,
        &req.nullifiers,
        &req.out_commitments,
        &req.in_lock_hashes,
        req.fee,
        &req.bind_digest,
    );
    blake3_domain(b"scruple-ecash-swapreq-v1", &buf)
}

pub(super) fn hash_melt_request(req: &MeltRequest) -> Hash32 {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(&(req.quote_id.len() as u32).to_le_bytes());
    buf.extend_from_slice(req.quote_id.as_bytes());
    encode_spend_common(
        &mut buf,
        req.in_tree_id,
        req.out_tree_id,
        &req.nullifiers,
        &req.out_commitments,
        &req.in_lock_hashes,
        req.fee,
        &req.bind_digest,
    );
    buf.extend_from_slice(&req.refund_note_id.unwrap_or([0u8; 32]));
    buf.extend_from_slice(&req.refund_lock_hash.unwrap_or([0u8; 32]));
    encode_optional_hint(&mut buf, req.refund_recovery_hint.as_ref());
    blake3_domain(b"scruple-ecash-meltreq-v1", &buf)
}
