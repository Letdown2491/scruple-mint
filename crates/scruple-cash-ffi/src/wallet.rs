//! Async thread-safe UniFFI wrapper around `scruple_cash_wallet::Wallet` plus stateless
//! offline inspection and validation helpers.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

use scruple_cash_core::{
    blake3_hash, compute_context_secret, compute_htlc_digest, compute_htlc_sha256_digest,
    decode_sub_seed_token, derive_sub_seed, encode_sub_seed_token, generate_mnemonic_24,
    mnemonic_to_master_seed, parse_address_for_network, parse_mnemonic_24, CoreError, Hash32,
    LockDescriptor, Network, P2pkLock, TokenV1, ADDR_VERSION_MULTISIG_SQISIGN_L1,
    DEFAULT_RESTORE_GAP_LIMIT, DUST_FLOOR, GRAINS_PER_SCRUPLE, PK_LEN, SUBSEED_TOKEN_VERSION_V1,
};
use scruple_cash_wallet::{
    PreparedReceiveBundle, PreparedReceiveReceipt, PreparedReceiveStore, Wallet, WalletDirLock,
    WalletError, WalletStore, MAX_PREPARED_RECEIVE_SECRETS,
};

use crate::error::{FfiResult, FfiWalletError};
use crate::types::{
    FfiAddressInfo, FfiCreatedWallet, FfiFederationBalance, FfiFederationInfo,
    FfiFederationSummary, FfiHtlcInvoice, FfiHtlcNoteResult, FfiHtlcPreimageStatus,
    FfiImportedPreparedNote, FfiMeltQuote, FfiMeltSpeed, FfiMeltSubmission, FfiMintQuote,
    FfiMintResult, FfiNetwork, FfiPendingMelt, FfiPendingReceive, FfiPendingSend,
    FfiPreparedReceiveBundle, FfiPreparedReceiveReceipt, FfiPreparedRecoverySummary,
    FfiProvisionedSubSeed, FfiProvisionedSubSeedRecord, FfiReceiveResult, FfiRecoverySummary,
    FfiRestoreSummary, FfiRestoredWallet, FfiSendResult, FfiSentToken, FfiSubSeedInfo,
    FfiSubSeedSlotStatus, FfiTokenInfo, FfiWalletNote, FfiWalletSnapshot,
};

fn parse_hash32_hex(label: &str, value: &str) -> FfiResult<Hash32> {
    let trimmed = value.trim();
    let bytes = hex::decode(trimmed).map_err(|e| FfiWalletError::InvalidArgument {
        detail: format!("invalid {label} hex: {e}"),
    })?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| FfiWalletError::InvalidArgument {
            detail: format!("invalid {label} length: expected 32 bytes, got {}", v.len()),
        })
}

fn parse_pk83_hex(label: &str, value: &str) -> FfiResult<[u8; PK_LEN]> {
    let trimmed = value.trim();
    let bytes = hex::decode(trimmed).map_err(|e| FfiWalletError::InvalidArgument {
        detail: format!("invalid {label} hex: {e}"),
    })?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| FfiWalletError::InvalidArgument {
            detail: format!(
                "invalid {label} length: expected {PK_LEN} bytes (166 hex chars), got {}",
                v.len()
            ),
        })
}

fn build_snapshot(wallet: &Wallet, sqisign_pubkey_hex: &str) -> FfiWalletSnapshot {
    let raw_balances = wallet.balances();
    let mut total_unspent_grains: u64 = 0;
    let mut total_pending_send_grains: u64 = 0;
    let mut total_unclaimed_sent_grains: u64 = 0;
    let mut total_pending_melt_grains: u64 = 0;
    let mut total_retired_tree_grains: u64 = 0;

    let mut balances = Vec::with_capacity(raw_balances.len());
    for b in raw_balances {
        total_unspent_grains = total_unspent_grains.saturating_add(b.unspent_grains);
        total_pending_send_grains = total_pending_send_grains.saturating_add(b.pending_send_grains);
        total_unclaimed_sent_grains =
            total_unclaimed_sent_grains.saturating_add(b.unclaimed_sent_grains);
        total_pending_melt_grains = total_pending_melt_grains.saturating_add(b.pending_melt_grains);
        total_retired_tree_grains = total_retired_tree_grains.saturating_add(b.retired_tree_grains);
        balances.push(b.into());
    }

    let data = wallet.data();
    let federations: Vec<FfiFederationSummary> =
        data.federations.values().map(Into::into).collect();
    let notes: Vec<FfiWalletNote> = data.notes.iter().map(Into::into).collect();
    let sent_tokens: Vec<FfiSentToken> = wallet.sent_tokens(None).iter().map(Into::into).collect();
    let pending_mints: Vec<FfiMintQuote> =
        data.pending_mint_quotes.values().map(Into::into).collect();
    let pending_sends: Vec<FfiPendingSend> = data.pending_sends.values().map(Into::into).collect();
    let pending_receives: Vec<FfiPendingReceive> =
        data.pending_receives.values().map(Into::into).collect();
    let pending_melts: Vec<FfiPendingMelt> = data.pending_melts.values().map(Into::into).collect();

    FfiWalletSnapshot {
        network: wallet.network().into(),
        sqisign_pubkey_hex: sqisign_pubkey_hex.to_string(),
        total_unspent_grains,
        total_pending_send_grains,
        total_unclaimed_sent_grains,
        total_pending_melt_grains,
        total_retired_tree_grains,
        federations,
        balances,
        notes,
        sent_tokens,
        pending_mints,
        pending_sends,
        pending_receives,
        pending_melts,
        is_sub_seed: wallet.is_sub_seed(),
        subseed_index: wallet.subseed_index(),
    }
}

/// Thread-safe, coroutine-friendly handle to a persisted multi-federation SIP-0002 eCash wallet.
#[derive(uniffi::Object)]
pub struct FfiWallet {
    inner: Mutex<Wallet>,
    sqisign_pubkey_hex: String,
    network: FfiNetwork,
    is_sub_seed: bool,
    subseed_index: Option<u32>,
    /// Held while this wallet is open, because a second copy would save its own older state over
    /// this one's. Declared after `inner`, so the wallet is dropped before the lock is released.
    _dir_lock: WalletDirLock,
}

impl FfiWallet {
    fn from_wallet(wallet: Wallet, dir_lock: WalletDirLock) -> Self {
        let sqisign_pubkey_hex = hex::encode(wallet.sqisign_pubkey());
        let network = wallet.network().into();
        let is_sub_seed = wallet.is_sub_seed();
        let subseed_index = wallet.subseed_index();
        Self {
            inner: Mutex::new(wallet),
            sqisign_pubkey_hex,
            network,
            is_sub_seed,
            subseed_index,
            _dir_lock: dir_lock,
        }
    }
}

/// How long opening a wallet waits for another copy to close. A closed wallet stays locked until
/// its last running call has finished.
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// Lock `wallet_dir` for as long as the returned lock is kept, creating the folder if `create` is
/// set. Each try touches the disk, so it runs on the blocking pool rather than an async worker.
async fn lock_wallet_dir(wallet_dir: &str, create: bool) -> FfiResult<WalletDirLock> {
    let deadline = Instant::now() + LOCK_WAIT;
    loop {
        let dir = wallet_dir.to_owned();
        let attempt =
            tokio::task::spawn_blocking(move || WalletStore::try_lock_wallet_dir(dir, create))
                .await
                .map_err(|e| FfiWalletError::Storage {
                    detail: format!("wallet lock task panicked: {e}"),
                })?;
        match attempt {
            Err(WalletError::WalletInUse(_)) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            result => return Ok(result?),
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl FfiWallet {
    /// Active network (`Mainnet`, `Testnet`, or `Devnet`) bound to this wallet.
    pub fn network(&self) -> FfiNetwork {
        self.network
    }

    /// This wallet's 83-byte SQIsign Round-3 Level 1 lock public key (166 lowercase hex chars).
    pub fn sqisign_pubkey_hex(&self) -> String {
        self.sqisign_pubkey_hex.clone()
    }

    /// Return `true` if this wallet is backed by a SIP-0003 sub-seed instead of a 24-word mnemonic.
    pub fn is_sub_seed(&self) -> bool {
        self.is_sub_seed
    }

    /// Return the SIP-0003 slot index (`>= 1`) for sub-seed wallets, or `None` for primary wallets.
    pub fn subseed_index(&self) -> Option<u32> {
        self.subseed_index
    }

    /// Return the 24-word BIP-39 recovery mnemonic for backup display.
    /// Fails with `InvalidArgument` on SIP-0003 sub-seed wallets (which never store a master phrase).
    pub async fn mnemonic(&self) -> FfiResult<String> {
        let w = self.inner.lock().await;
        w.mnemonic_opt()
            .map(str::to_string)
            .ok_or_else(|| FfiWalletError::InvalidArgument {
                detail: "sub-seed wallet has no 24-word mnemonic".into(),
            })
    }

    /// Return `Some(mnemonic)` for primary 24-word wallets, or `None` for SIP-0003 sub-seed wallets.
    pub async fn mnemonic_opt(&self) -> Option<String> {
        let w = self.inner.lock().await;
        w.mnemonic_opt().map(str::to_string)
    }

    /// Return `true` if this primary wallet has confirmed its starting SIP-0003 slot index for
    /// sequential provisioning (`provision_next_sub_seed`). Returns `false` on primary wallets
    /// imported or restored from an existing 24-word mnemonic until `confirm_next_subseed_index`
    /// is called, and `false` on sub-seed wallets.
    pub async fn is_subseed_allocation_confirmed(&self) -> bool {
        let w = self.inner.lock().await;
        w.is_subseed_allocation_confirmed()
    }

    /// Confirm the starting SIP-0003 child slot index (`>= 1`) for sequential provisioning on a
    /// primary wallet, advancing `next_subseed_index` monotonically to at least `min_next_index`
    /// and persisting the confirmation. Refuses index `0` and refuses on sub-seed wallets.
    pub async fn confirm_next_subseed_index(&self, min_next_index: u32) -> FfiResult<u32> {
        let mut w = self.inner.lock().await;
        Ok(w.confirm_next_subseed_index(min_next_index)?)
    }

    /// Deterministically derive a SIP-0003 `xslsubA...` provisioning token for slot `subseed_index`
    /// (`>= 1`), persisting active slot metadata and advancing `next_subseed_index` so sequential
    /// provisioning never hands out the same slot twice. Refuses index `0`, refuses `Retired` or
    /// `Compromised` slots, and refuses if called on a sub-seed wallet.
    pub async fn derive_sub_seed_token(&self, subseed_index: u32) -> FfiResult<String> {
        let mut w = self.inner.lock().await;
        Ok(w.derive_sub_seed_token(subseed_index)?.to_string())
    }

    /// Allocate the next sequential SIP-0003 child slot on this primary wallet, persist non-secret
    /// slot metadata, and return `(subseed_index, token, label)`. Refuses on sub-seed wallets and
    /// refuses on imported/restored primary wallets until `confirm_next_subseed_index` is called.
    pub async fn provision_next_sub_seed(
        &self,
        label: Option<String>,
    ) -> FfiResult<FfiProvisionedSubSeed> {
        let mut w = self.inner.lock().await;
        let (subseed_index, token) = w.provision_next_sub_seed(label.clone())?;
        Ok(FfiProvisionedSubSeed {
            subseed_index,
            token: token.to_string(),
            label: label.unwrap_or_default(),
        })
    }

    /// Return non-secret metadata for all SIP-0003 child slots provisioned from this primary wallet.
    pub async fn provisioned_subseeds(&self) -> Vec<FfiProvisionedSubSeedRecord> {
        let w = self.inner.lock().await;
        w.provisioned_subseeds()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    /// Update the status (`Active`, `Retired`, `Compromised`) and optional label of a SIP-0003
    /// child slot on this primary wallet. Transitions are strictly monotonic (`Retired` and
    /// `Compromised` cannot be reactivated; `Compromised` is permanent). Refuses index `0` and
    /// refuses on sub-seed wallets.
    pub async fn set_sub_seed_status(
        &self,
        subseed_index: u32,
        status: FfiSubSeedSlotStatus,
        label: Option<String>,
    ) -> FfiResult<FfiProvisionedSubSeedRecord> {
        let mut w = self.inner.lock().await;
        let rec = w.set_sub_seed_status(subseed_index, status.into(), label)?;
        Ok(rec.into())
    }

    /// Return a complete point-in-time snapshot of balances, federations, notes, and pending ops.
    pub async fn snapshot(&self) -> FfiWalletSnapshot {
        let w = self.inner.lock().await;
        build_snapshot(&w, &self.sqisign_pubkey_hex)
    }

    /// Return current per-federation balances.
    pub async fn balances(&self) -> Vec<FfiFederationBalance> {
        let w = self.inner.lock().await;
        w.balances().into_iter().map(Into::into).collect()
    }

    /// Return total unspent balance in grains for a single federation.
    pub async fn balance_for_federation(&self, federation_id: String) -> FfiResult<u64> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let w = self.inner.lock().await;
        Ok(w.balance_for_federation(&fed_id))
    }

    /// Update the configurable per-federation soft balance cap (in grains).
    pub async fn set_soft_balance_cap(
        &self,
        federation_id: String,
        cap_grains: u64,
    ) -> FfiResult<()> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let mut w = self.inner.lock().await;
        w.set_soft_balance_cap(&fed_id, cap_grains)?;
        Ok(())
    }

    /// Return the highest ML-DSA-65 quorum-attested BFT `epoch_timestamp` persisted for a federation.
    pub async fn attested_epoch_timestamp(&self, federation_id: String) -> FfiResult<u64> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let w = self.inner.lock().await;
        Ok(w.attested_epoch_timestamp(&fed_id)?)
    }

    /// Join a federation from one or more bootstrap guardian URLs.
    /// Enforces network match, normative `3M > 2N` quorum safety, deterministic `federation_id`,
    /// and `M-of-N` ML-DSA-65 root attestation before persisting.
    pub async fn join_federation(
        &self,
        bootstrap_urls: Vec<String>,
        soft_balance_cap_grains: Option<u64>,
    ) -> FfiResult<FfiFederationInfo> {
        let mut w = self.inner.lock().await;
        let info = w
            .join_federation(&bootstrap_urls, soft_balance_cap_grains)
            .await?;
        Ok((&info).into())
    }

    /// Refresh federation metadata, fee policy, retired trees, and ML-DSA-65 attested root.
    pub async fn sync_federation(&self, federation_id: String) -> FfiResult<FfiFederationInfo> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let mut w = self.inner.lock().await;
        let info = w.sync_federation(&fed_id).await?;
        Ok((&info).into())
    }

    /// Reconcile local note states against the federation via privacy-padded `/v1/checkstate`.
    /// Returns the number of local notes whose state changed.
    pub async fn sync_note_states(&self, federation_id: String) -> FfiResult<u64> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let mut w = self.inner.lock().await;
        let updated = w.sync_note_states(&fed_id).await?;
        Ok(updated as u64)
    }

    /// Migrate unspent notes from retired trees into the federation's active tree via cross-tree swap.
    /// Returns the number of notes migrated.
    pub async fn migrate_retired_notes(&self, federation_id: String) -> FfiResult<u64> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let mut w = self.inner.lock().await;
        let migrated = w.migrate_retired_notes(&fed_id).await?;
        Ok(migrated as u64)
    }

    /// Request a Scruple L1 (`xsl2:` multisig) deposit quote to mint eCash.
    pub async fn mint_quote(
        &self,
        federation_id: String,
        amount_grains: u64,
    ) -> FfiResult<FfiMintQuote> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let mut w = self.inner.lock().await;
        let quote = w.mint_quote(&fed_id, amount_grains).await?;
        Ok(FfiMintQuote::from_quote(&quote, Some(hex::encode(fed_id))))
    }

    /// Poll an L1 deposit mint quote, verifying its `M-of-N` ML-DSA-65 attestation signatures.
    pub async fn poll_mint_quote(
        &self,
        federation_id: String,
        quote_id: String,
    ) -> FfiResult<FfiMintQuote> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let mut w = self.inner.lock().await;
        let quote = w.poll_mint_quote(&fed_id, &quote_id).await?;
        Ok(FfiMintQuote::from_quote(&quote, Some(hex::encode(fed_id))))
    }

    /// Claim eCash notes for a `PAID` deposit quote (zero STARK required; idempotent on retry).
    pub async fn mint(&self, federation_id: String, quote_id: String) -> FfiResult<FfiMintResult> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let mut w = self.inner.lock().await;
        let (note, resp) = w.mint(&fed_id, &quote_id).await?;
        Ok(FfiMintResult::new(&note, &resp))
    }

    /// Poll a deposit quote until `PAID` and immediately mint the resulting eCash note.
    pub async fn mint_wait(
        &self,
        federation_id: String,
        quote_id: String,
        poll_interval_ms: u64,
        timeout_ms: u64,
    ) -> FfiResult<FfiMintResult> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let mut w = self.inner.lock().await;
        let (note, resp) = w
            .mint_wait(
                &fed_id,
                &quote_id,
                Duration::from_millis(poll_interval_ms.max(100)),
                Duration::from_millis(timeout_ms.max(1_000)),
            )
            .await?;
        Ok(FfiMintResult::new(&note, &resp))
    }

    /// Send an exact `amount_grains` portable `scashA...` bearer note (proves STARK `/v1/swap`).
    pub async fn send(
        &self,
        federation_id: String,
        amount_grains: u64,
        memo: String,
    ) -> FfiResult<FfiSendResult> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let mut w = self.inner.lock().await;
        let res = w.send(&fed_id, amount_grains, &memo).await?;
        Ok(res.into())
    }

    /// Send an exact `amount_grains` note locked with a post-quantum SQIsign P2PK lock.
    /// If `locktime_offset_secs` is `Some(offset)` (`> 0`), the sender can reclaim after
    /// `attested_epoch_timestamp + offset`.
    pub async fn send_p2pk(
        &self,
        federation_id: String,
        amount_grains: u64,
        receiver_pk_hex: String,
        locktime_offset_secs: Option<u64>,
        memo: String,
    ) -> FfiResult<FfiSendResult> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let receiver_pk = parse_pk83_hex("receiver_pk_hex", &receiver_pk_hex)?;
        let mut w = self.inner.lock().await;
        let locktime = match locktime_offset_secs {
            None | Some(0) => 0,
            Some(offset) => {
                let _ = w.sync_federation(&fed_id).await?;
                let attested_ts = w.attested_epoch_timestamp(&fed_id)?;
                attested_ts
                    .checked_add(offset)
                    .ok_or_else(|| FfiWalletError::InvalidArgument {
                        detail: "P2PK locktime overflow".into(),
                    })?
            }
        };
        let refund_pk = if locktime == 0 {
            [0u8; PK_LEN]
        } else {
            w.sqisign_pubkey()
        };
        let lock = LockDescriptor::P2pk(P2pkLock {
            receiver_pk,
            locktime,
            refund_pk,
        });
        let res = w
            .send_with_lock(&fed_id, amount_grains, &memo, Some(lock))
            .await?;
        Ok(res.into())
    }

    /// Send an exact `amount_grains` note locked with a post-quantum SQIsign P2PK lock whose
    /// note secret is derived via SIP-0002 §3.7 `scruple-ecash-context-v1` from
    /// `(context_hash_hex, note_index = 0, salt_hex)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_p2pk_with_context(
        &self,
        federation_id: String,
        amount_grains: u64,
        receiver_pk_hex: String,
        locktime_offset_secs: Option<u64>,
        memo: String,
        context_hash_hex: String,
        salt_hex: String,
    ) -> FfiResult<FfiSendResult> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let receiver_pk = parse_pk83_hex("receiver_pk_hex", &receiver_pk_hex)?;
        let context_hash = parse_hash32_hex("context_hash_hex", &context_hash_hex)?;
        let salt = parse_hash32_hex("salt_hex", &salt_hex)?;
        let secret = compute_context_secret(&context_hash, 0, &salt);
        let mut w = self.inner.lock().await;
        let locktime = match locktime_offset_secs {
            None | Some(0) => 0,
            Some(offset) => {
                let _ = w.sync_federation(&fed_id).await?;
                let attested_ts = w.attested_epoch_timestamp(&fed_id)?;
                attested_ts
                    .checked_add(offset)
                    .ok_or_else(|| FfiWalletError::InvalidArgument {
                        detail: "P2PK locktime overflow".into(),
                    })?
            }
        };
        let refund_pk = if locktime == 0 {
            [0u8; PK_LEN]
        } else {
            w.sqisign_pubkey()
        };
        let lock = LockDescriptor::P2pk(P2pkLock {
            receiver_pk,
            locktime,
            refund_pk,
        });
        let res = w
            .send_with_lock_and_secret(&fed_id, amount_grains, &memo, Some(lock), Some(secret))
            .await?;
        Ok(res.into())
    }

    /// Resume an interrupted write-ahead send by its `request_id`.
    pub async fn resume_pending_send(&self, request_id: String) -> FfiResult<FfiSendResult> {
        let mut w = self.inner.lock().await;
        let res = w.resume_pending_send(&request_id).await?;
        Ok(res.into())
    }

    /// Return persisted outgoing sent tokens (optionally filtered to one federation), newest first.
    pub async fn sent_tokens(&self, federation_id: Option<String>) -> FfiResult<Vec<FfiSentToken>> {
        let fed_id = match federation_id {
            Some(ref s) if !s.trim().is_empty() => Some(parse_hash32_hex("federation_id", s)?),
            _ => None,
        };
        let w = self.inner.lock().await;
        Ok(w.sent_tokens(fed_id.as_ref())
            .iter()
            .map(Into::into)
            .collect())
    }

    /// Quorum-check all `Unclaimed` outgoing sent tokens on `federation_id` and return the count
    /// of records whose state transitioned.
    pub async fn sync_sent_token_states(&self, federation_id: String) -> FfiResult<u64> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let mut w = self.inner.lock().await;
        let updated = w.sync_sent_token_states(&fed_id).await?;
        Ok(updated as u64)
    }

    /// Reclaim an `Unclaimed` outgoing bearer sent token back into this wallet's balance.
    pub async fn reclaim_sent_token(&self, sent_id: String) -> FfiResult<FfiReceiveResult> {
        let mut w = self.inner.lock().await;
        let (note, swap) = w.reclaim_sent_token(&sent_id).await?;
        Ok(FfiReceiveResult::new(&note, &swap))
    }

    /// Dismiss a terminal (`ClaimedByRecipient` / `ReclaimedBySelf`) sent token record from local
    /// history. Refuses to delete `Unclaimed` tokens.
    pub async fn dismiss_sent_token(&self, sent_id: String) -> FfiResult<bool> {
        let mut w = self.inner.lock().await;
        Ok(w.dismiss_sent_token(&sent_id)?)
    }

    /// Receive an incoming `scashA...` token with mandatory swap-on-receipt into a fresh
    /// receiver-HD-derived note with encrypted recovery hint. Auto-joins & verifies the
    /// federation if not yet joined.
    pub async fn receive(&self, token: String) -> FfiResult<FfiReceiveResult> {
        let mut w = self.inner.lock().await;
        let (note, swap) = w.receive(token.trim()).await?;
        Ok(FfiReceiveResult::new(&note, &swap))
    }

    /// Prepare a bounded, refillable pool (`1..=32`) of SIP-0002 prepared receive secrets for
    /// `federation_id`'s current `active_tree_id`, allowing a locked [`FfiPreparedReceiver`] to
    /// execute bearer swap-on-receipt without unlocking the wallet seed.
    pub async fn prepare_receive_secrets(
        &self,
        federation_id: String,
        target_count: u32,
    ) -> FfiResult<FfiPreparedReceiveBundle> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let mut w = self.inner.lock().await;
        let bundle = w.prepare_receive_secrets(&fed_id, target_count)?;
        FfiPreparedReceiveBundle::try_from_bundle(&bundle)
    }

    /// Cryptographically verify and import a single prepared-receive receipt JSON produced while
    /// locked. Re-verifies deterministic secret derivation, deterministic `request_id`, ML-DSA-65
    /// attestations, and Merkle inclusion, and verifies any matching `Unclaimed` outbox entry via
    /// quorum `/v1/checkstate` before transitioning outbox state.
    pub async fn import_prepared_receive(
        &self,
        receipt_json: String,
    ) -> FfiResult<FfiImportedPreparedNote> {
        let receipt = PreparedReceiveReceipt::from_json(&receipt_json)?;
        let mut w = self.inner.lock().await;
        let (note, inserted) = w.import_prepared_receive(&receipt).await?;
        Ok(FfiImportedPreparedNote {
            receipt_id: receipt.id,
            note: (&note).into(),
            inserted,
        })
    }

    /// Cryptographically verify and import a batch of prepared-receive receipt JSON payloads.
    pub async fn import_prepared_receives(
        &self,
        receipt_jsons: Vec<String>,
    ) -> FfiResult<Vec<FfiImportedPreparedNote>> {
        let mut parsed = Vec::with_capacity(receipt_jsons.len());
        for raw in &receipt_jsons {
            parsed.push(PreparedReceiveReceipt::from_json(raw)?);
        }
        let mut w = self.inner.lock().await;
        let mut out = Vec::with_capacity(parsed.len());
        for receipt in &parsed {
            let (note, inserted) = w.import_prepared_receive(receipt).await?;
            out.push(FfiImportedPreparedNote {
                receipt_id: receipt.id.clone(),
                note: (&note).into(),
                inserted,
            });
        }
        Ok(out)
    }

    /// Melt (withdraw) eCash back to a Scruple L1 Bech32m address (`xsl1p...`/`xsl1z...` etc.).
    /// `use_refund_note = false` selects Path A (Clean Un-spend, recommended default);
    /// `true` selects Path B (BFT Refund-Note Mint).
    pub async fn melt(
        &self,
        federation_id: String,
        target_address: String,
        amount_grains: u64,
        speed: FfiMeltSpeed,
        use_refund_note: bool,
    ) -> FfiResult<FfiMeltSubmission> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let mut w = self.inner.lock().await;
        let sub = w
            .melt(
                &fed_id,
                target_address.trim(),
                amount_grains,
                speed.into(),
                use_refund_note,
            )
            .await?;
        Ok(sub.into())
    }

    /// Poll a confirmation-atomic melt quote and reconcile local notes automatically on terminal
    /// states (`Confirmed` or `Refunded`).
    pub async fn poll_melt(
        &self,
        federation_id: String,
        quote_id: String,
    ) -> FfiResult<FfiMeltQuote> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let mut w = self.inner.lock().await;
        let quote = w.poll_melt(&fed_id, &quote_id).await?;
        Ok((&quote).into())
    }

    /// Execute/retry an unsubmitted write-ahead pending melt by its `quote_id`.
    pub async fn execute_pending_melt(&self, quote_id: String) -> FfiResult<FfiMeltSubmission> {
        let mut w = self.inner.lock().await;
        let sub = w.execute_pending_melt(&quote_id).await?;
        Ok(sub.into())
    }

    /// Resume all interrupted sends, receives, mints, and melts persisted on disk.
    pub async fn recover_pending(&self) -> FfiResult<FfiRecoverySummary> {
        let mut w = self.inner.lock().await;
        let summary = w.recover_pending().await?;
        Ok(summary.into())
    }

    /// Scan a joined federation using privacy-padded `/v1/restore` + `/v1/checkstate` to recover
    /// unspent seed-derived notes.
    pub async fn restore_federation(
        &self,
        federation_id: String,
        gap_limit: Option<u32>,
    ) -> FfiResult<FfiRestoreSummary> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let mut w = self.inner.lock().await;
        let summary = w
            .restore_federation(&fed_id, gap_limit.unwrap_or(DEFAULT_RESTORE_GAP_LIMIT))
            .await?;
        Ok(summary.into())
    }

    /// Create a post-quantum BLAKE3 + SQIsign HTLC invoice and persist its 32-byte preimage.
    /// Optionally bind the invoice to a specific `federation_id`.
    pub async fn htlc_create_invoice(
        &self,
        amount_grains: u64,
        federation_id: Option<String>,
    ) -> FfiResult<FfiHtlcInvoice> {
        let fed_id = match federation_id {
            Some(s) if !s.trim().is_empty() => Some(parse_hash32_hex("federation_id", &s)?),
            _ => None,
        };
        let mut w = self.inner.lock().await;
        let (invoice, preimage) = match fed_id {
            Some(ref id) => w.htlc_create_invoice_for_federation(id, amount_grains)?,
            None => w.htlc_create_invoice(amount_grains)?,
        };
        Ok(FfiHtlcInvoice::new(invoice, preimage))
    }

    /// Lock a post-quantum HTLC note on `federation_id` with `locktime_offset_secs > 0`.
    pub async fn htlc_create_note(
        &self,
        federation_id: String,
        amount_grains: u64,
        htlc_digest_hex: String,
        receiver_pk_hex: String,
        locktime_offset_secs: u64,
        memo: String,
    ) -> FfiResult<FfiHtlcNoteResult> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let htlc_digest = parse_hash32_hex("htlc_digest_hex", &htlc_digest_hex)?;
        let receiver_pk = parse_pk83_hex("receiver_pk_hex", &receiver_pk_hex)?;
        let mut w = self.inner.lock().await;
        let (send_res, lock) = w
            .htlc_create_note(
                &fed_id,
                amount_grains,
                htlc_digest,
                receiver_pk,
                locktime_offset_secs,
                &memo,
            )
            .await?;
        Ok(FfiHtlcNoteResult::new(send_res, lock))
    }

    /// Lock a Lightning-compatible SHA-256 HTLC note (tag `0x03`) on `federation_id` with
    /// `locktime_offset_secs > 0`. Refuses if the federation does not advertise tag `0x03`.
    pub async fn htlc_create_sha256_note(
        &self,
        federation_id: String,
        amount_grains: u64,
        payment_hash_hex: String,
        receiver_pk_hex: String,
        locktime_offset_secs: u64,
        memo: String,
    ) -> FfiResult<FfiHtlcNoteResult> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let payment_hash = parse_hash32_hex("payment_hash_hex", &payment_hash_hex)?;
        let receiver_pk = parse_pk83_hex("receiver_pk_hex", &receiver_pk_hex)?;
        let mut w = self.inner.lock().await;
        let (send_res, lock) = w
            .htlc_create_sha256_note(
                &fed_id,
                amount_grains,
                payment_hash,
                receiver_pk,
                locktime_offset_secs,
                &memo,
            )
            .await?;
        Ok(FfiHtlcNoteResult::new_sha256(send_res, lock))
    }

    /// Claim an incoming HTLC (BLAKE3 `0x02` or SHA-256 `0x03`) `scashA...` note by supplying the
    /// 32-byte preimage hex.
    pub async fn htlc_claim(
        &self,
        token: String,
        preimage_hex: String,
    ) -> FfiResult<FfiReceiveResult> {
        let preimage = parse_hash32_hex("preimage_hex", &preimage_hex)?;
        let mut w = self.inner.lock().await;
        let (note, swap) = w.htlc_claim(token.trim(), preimage).await?;
        Ok(FfiReceiveResult::new(&note, &swap))
    }

    /// Reclaim an expired HTLC (`0x02` or `0x03`) or P2PK `scashA...` note after consensus
    /// `epoch_timestamp >= locktime`.
    pub async fn htlc_refund(&self, token: String) -> FfiResult<FfiReceiveResult> {
        let mut w = self.inner.lock().await;
        let (note, swap) = w.htlc_refund(token.trim()).await?;
        Ok(FfiReceiveResult::new(&note, &swap))
    }

    /// Ask the federation whether an HTLC (`0x02` or `0x03`) `scashA...` note has been claimed, and
    /// return the preimage if so. The preimage is checked against the note's hash lock.
    pub async fn htlc_check_preimage(&self, token: String) -> FfiResult<FfiHtlcPreimageStatus> {
        let w = self.inner.lock().await;
        Ok(w.htlc_check_preimage(token.trim()).await?.into())
    }
}

// ---------------------------------------------------------------------------
// Seedless Prepared-Receive Store (`FfiPreparedReceiver`, SIP-0002 §3.6 / #24)
// ---------------------------------------------------------------------------

/// Thread-safe, directory-locked seedless bearer receiver holding ONLY pre-derived one-way
/// prepared receive secrets and pinned federation snapshots (zero seed/mnemonic).
#[derive(uniffi::Object)]
pub struct FfiPreparedReceiver {
    inner: Mutex<PreparedReceiveStore>,
    network: FfiNetwork,
}

#[uniffi::export(async_runtime = "tokio")]
impl FfiPreparedReceiver {
    /// Active network (`Mainnet`, `Testnet`, or `Devnet`) bound to this prepared-receive store.
    pub fn network(&self) -> FfiNetwork {
        self.network
    }

    /// Merge a serialized `PreparedReceiveBundle` produced by `FfiWallet::prepare_receive_secrets`.
    /// Returns the number of newly added unused secrets (never re-adds consumed counters).
    pub async fn store_bundle(&self, bundle_json: String) -> FfiResult<u32> {
        let bundle = PreparedReceiveBundle::from_json(&bundle_json)?;
        let mut store = self.inner.lock().await;
        let added = store.store_bundle(bundle)?;
        Ok(added as u32)
    }

    /// Return the number of unused prepared receive secrets currently available for `federation_id`
    /// (on `tree_id` if provided, or the pinned snapshot's `active_tree_id` if `None`).
    pub async fn available_secret_count(
        &self,
        federation_id: String,
        tree_id: Option<u32>,
    ) -> FfiResult<u32> {
        let fed_id = parse_hash32_hex("federation_id", &federation_id)?;
        let store = self.inner.lock().await;
        Ok(store.available_secret_count(&fed_id, tree_id) as u32)
    }

    /// Seedlessly receive an incoming plain-bearer `scashA...` token using a single-use prepared
    /// receive secret. Fails with `UnlockRequired` for locked tokens, tree rotations, or an empty
    /// pool, and `UnknownFederation` for unpinned federations.
    pub async fn receive(&self, token: String) -> FfiResult<FfiPreparedReceiveReceipt> {
        let mut store = self.inner.lock().await;
        let receipt = store.receive(token.trim()).await?;
        FfiPreparedReceiveReceipt::try_from_receipt(&receipt)
    }

    /// Resume any interrupted pre-swap WAL entries persisted on disk without burning extra secrets.
    /// Automatically recovers committed outputs via `/v1/restore` (e.g., after server idempotency
    /// cache eviction) and cleans up dead WAL entries whose inputs are confirmed `Spent | Pruned`
    /// while retaining their counters permanently in `consumed_counters`.
    pub async fn recover_pending(&self) -> FfiResult<FfiPreparedRecoverySummary> {
        let mut store = self.inner.lock().await;
        let summary = store.recover_pending().await?;
        FfiPreparedRecoverySummary::try_from_summary(&summary)
    }

    /// Return the sorted WAL keys (`"{fed_id_hex}:{in_tree_id}:{nf0_hex}"`) of all in-flight
    /// pre-swap receives currently persisted on disk.
    pub async fn pending_receive_keys(&self) -> Vec<String> {
        let store = self.inner.lock().await;
        store.pending_receive_keys()
    }

    /// Explicitly abandon a persisted pre-swap WAL entry by `pending_key`, retaining its
    /// `(fed_id, out_tree_id, counter)` permanently in `consumed_counters` (never reused).
    ///
    /// When `force` is `false`, refuses if our output note already committed on-chain
    /// (`/v1/restore`) or if inputs are `Pending`, indeterminate, or still `Unspent`
    /// (`/v1/checkstate`). Returns `true` if removed, or `false` if not found.
    pub async fn abandon_pending(&self, pending_key: String, force: bool) -> FfiResult<bool> {
        let mut store = self.inner.lock().await;
        Ok(store.abandon_pending(&pending_key, force).await?)
    }

    /// Return all unacknowledged receipts awaiting verified import into `FfiWallet`.
    pub async fn pending_receipts(&self) -> FfiResult<Vec<FfiPreparedReceiveReceipt>> {
        let store = self.inner.lock().await;
        let mut out = Vec::new();
        for r in store.pending_receipts() {
            out.push(FfiPreparedReceiveReceipt::try_from_receipt(&r)?);
        }
        Ok(out)
    }

    /// Acknowledge receipt IDs already imported into `FfiWallet`, removing them from
    /// `pending_receipts` while preserving consumed-counter and replay history.
    pub async fn acknowledge_imported(&self, receipt_ids: Vec<String>) -> FfiResult<u32> {
        let mut store = self.inner.lock().await;
        Ok(store.acknowledge_imported(&receipt_ids)? as u32)
    }
}

/// Open or create a durable, directory-locked seedless prepared-receive store in `store_dir`
/// (keep in a separate directory from biometric-locked `wallet.json`).
#[uniffi::export(async_runtime = "tokio")]
pub async fn open_prepared_receiver(
    store_dir: String,
    network: FfiNetwork,
    passphrase: Option<String>,
) -> FfiResult<Arc<FfiPreparedReceiver>> {
    let deadline = Instant::now() + LOCK_WAIT;
    let net: Network = network.into();
    loop {
        let dir = store_dir.clone();
        let pass = passphrase.clone();
        let attempt = tokio::task::spawn_blocking(move || {
            PreparedReceiveStore::open_or_create(dir, net, pass)
        })
        .await
        .map_err(|e| FfiWalletError::Storage {
            detail: format!("prepared receiver open task panicked: {e}"),
        })?;
        match attempt {
            Ok(store) => {
                return Ok(Arc::new(FfiPreparedReceiver {
                    inner: Mutex::new(store),
                    network,
                }));
            }
            Err(WalletError::WalletInUse(_)) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Return the maximum number of unused prepared receive secrets per `(federation_id, tree_id)` (`32`).
#[uniffi::export]
pub fn max_prepared_receive_secrets() -> u32 {
    MAX_PREPARED_RECEIVE_SECRETS as u32
}

// ---------------------------------------------------------------------------
// Top-level Async Constructors
// ---------------------------------------------------------------------------

/// Create a brand-new 24-word BIP-39 wallet on disk (optionally Argon2id + ChaCha20-Poly1305
/// encrypted with `passphrase`).
#[uniffi::export(async_runtime = "tokio")]
pub async fn create_wallet(
    wallet_dir: String,
    network: FfiNetwork,
    passphrase: Option<String>,
    default_soft_cap_grains: Option<u64>,
) -> FfiResult<FfiCreatedWallet> {
    let dir_lock = lock_wallet_dir(&wallet_dir, true).await?;
    tokio::task::spawn_blocking(move || {
        let created = Wallet::init(
            wallet_dir,
            network.into(),
            passphrase,
            default_soft_cap_grains,
        );
        let (wallet, mnemonic) = match created {
            Ok(created) => created,
            Err(e) => {
                dir_lock.discard_if_unused();
                return Err(e.into());
            }
        };
        Ok(FfiCreatedWallet {
            wallet: Arc::new(FfiWallet::from_wallet(wallet, dir_lock)),
            mnemonic,
        })
    })
    .await
    .map_err(|e| FfiWalletError::Storage {
        detail: format!("wallet init task panicked: {e}"),
    })?
}

/// Initialize a new wallet from an existing 24-word BIP-39 mnemonic without scanning federations yet.
#[uniffi::export(async_runtime = "tokio")]
pub async fn wallet_from_mnemonic(
    wallet_dir: String,
    network: FfiNetwork,
    mnemonic_phrase: String,
    passphrase: Option<String>,
    default_soft_cap_grains: Option<u64>,
) -> FfiResult<Arc<FfiWallet>> {
    parse_mnemonic_24(&mnemonic_phrase)?; // Before locking creates the folder.
    let dir_lock = lock_wallet_dir(&wallet_dir, true).await?;
    tokio::task::spawn_blocking(move || {
        let imported = Wallet::from_mnemonic(
            wallet_dir,
            network.into(),
            &mnemonic_phrase,
            passphrase,
            default_soft_cap_grains,
        );
        match imported {
            Ok(wallet) => Ok(Arc::new(FfiWallet::from_wallet(wallet, dir_lock))),
            Err(e) => {
                dir_lock.discard_if_unused();
                Err(e.into())
            }
        }
    })
    .await
    .map_err(|e| FfiWalletError::Storage {
        detail: format!("wallet from_mnemonic task panicked: {e}"),
    })?
}

/// Open an existing persisted wallet and verify that its network matches `expected_network`.
// Only one copy can be open at a time: this fails with `WalletInUse` if another stays open. (A
// plain comment, because UniFFI hashes doc comments into the API checksum.)
#[uniffi::export(async_runtime = "tokio")]
pub async fn open_wallet(
    wallet_dir: String,
    expected_network: FfiNetwork,
    passphrase: Option<String>,
) -> FfiResult<Arc<FfiWallet>> {
    // Locking first means the check for a wallet can't race a create in another copy.
    let dir_lock = lock_wallet_dir(&wallet_dir, false).await?;
    tokio::task::spawn_blocking(move || {
        match Wallet::open(wallet_dir, expected_network.into(), passphrase) {
            Ok(wallet) => Ok(Arc::new(FfiWallet::from_wallet(wallet, dir_lock))),
            Err(e) => {
                dir_lock.discard_if_unused();
                Err(e.into())
            }
        }
    })
    .await
    .map_err(|e| FfiWalletError::Storage {
        detail: format!("wallet open task panicked: {e}"),
    })?
}

/// Restore a wallet from a 24-word BIP-39 mnemonic across one or more federation URLs using
/// privacy-padded `/v1/restore` + `/v1/checkstate` batches while preserving monotonic HD counters.
#[uniffi::export(async_runtime = "tokio")]
pub async fn restore_wallet(
    wallet_dir: String,
    network: FfiNetwork,
    mnemonic_phrase: String,
    passphrase: Option<String>,
    federation_urls: Vec<String>,
    gap_limit: Option<u32>,
) -> FfiResult<FfiRestoredWallet> {
    parse_mnemonic_24(&mnemonic_phrase)?; // Before locking creates the folder.
    let dir_lock = lock_wallet_dir(&wallet_dir, true).await?;
    let restored = Wallet::restore_from_mnemonic(
        wallet_dir,
        network.into(),
        &mnemonic_phrase,
        passphrase,
        &federation_urls,
        gap_limit,
    )
    .await;
    let (wallet, summaries) = match restored {
        Ok(restored) => restored,
        Err(e) => {
            dir_lock.discard_if_unused();
            return Err(e.into());
        }
    };
    let ffi_wallet =
        tokio::task::spawn_blocking(move || Arc::new(FfiWallet::from_wallet(wallet, dir_lock)))
            .await
            .map_err(|e| FfiWalletError::Storage {
                detail: format!("wallet key derivation task panicked: {e}"),
            })?;
    Ok(FfiRestoredWallet {
        wallet: ffi_wallet,
        summaries: summaries.into_iter().map(Into::into).collect(),
    })
}

/// Initialize a new isolated SIP-0003 sub-seed wallet from an `xslsubA...` envelope without
/// scanning federations yet. Strictly validates per SIP-0003 §3.4 and refuses overwriting an
/// existing wallet. Never persists a master mnemonic.
#[uniffi::export(async_runtime = "tokio")]
pub async fn wallet_from_sub_seed(
    wallet_dir: String,
    network: FfiNetwork,
    sub_seed_token: String,
    passphrase: Option<String>,
    default_soft_cap_grains: Option<u64>,
) -> FfiResult<Arc<FfiWallet>> {
    decode_sub_seed_token(&sub_seed_token)?; // Before locking creates the folder.
    let dir_lock = lock_wallet_dir(&wallet_dir, true).await?;
    tokio::task::spawn_blocking(move || {
        let imported = Wallet::from_sub_seed(
            wallet_dir,
            network.into(),
            &sub_seed_token,
            passphrase,
            default_soft_cap_grains,
        );
        match imported {
            Ok(wallet) => Ok(Arc::new(FfiWallet::from_wallet(wallet, dir_lock))),
            Err(e) => {
                dir_lock.discard_if_unused();
                Err(e.into())
            }
        }
    })
    .await
    .map_err(|e| FfiWalletError::Storage {
        detail: format!("wallet from_sub_seed task panicked: {e}"),
    })?
}

/// Restore an isolated SIP-0003 sub-seed wallet from an `xslsubA...` envelope across one or more
/// federation URLs using privacy-padded `/v1/restore` + `/v1/checkstate`.
#[uniffi::export(async_runtime = "tokio")]
pub async fn restore_wallet_from_sub_seed(
    wallet_dir: String,
    network: FfiNetwork,
    sub_seed_token: String,
    passphrase: Option<String>,
    federation_urls: Vec<String>,
    gap_limit: Option<u32>,
) -> FfiResult<FfiRestoredWallet> {
    decode_sub_seed_token(&sub_seed_token)?; // Before locking creates the folder.
    let dir_lock = lock_wallet_dir(&wallet_dir, true).await?;
    let restored = Wallet::restore_from_sub_seed(
        wallet_dir,
        network.into(),
        &sub_seed_token,
        passphrase,
        &federation_urls,
        gap_limit,
    )
    .await;
    let (wallet, summaries) = match restored {
        Ok(restored) => restored,
        Err(e) => {
            dir_lock.discard_if_unused();
            return Err(e.into());
        }
    };
    let ffi_wallet =
        tokio::task::spawn_blocking(move || Arc::new(FfiWallet::from_wallet(wallet, dir_lock)))
            .await
            .map_err(|e| FfiWalletError::Storage {
                detail: format!("wallet key derivation task panicked: {e}"),
            })?;
    Ok(FfiRestoredWallet {
        wallet: ffi_wallet,
        summaries: summaries.into_iter().map(Into::into).collect(),
    })
}

/// Restore a specific SIP-0003 child slot (`subseed_index >= 1`) directly from a master 24-word
/// BIP-39 mnemonic across one or more federation URLs without persisting the master mnemonic.
#[uniffi::export(async_runtime = "tokio")]
pub async fn restore_sub_seed_wallet_from_mnemonic(
    wallet_dir: String,
    network: FfiNetwork,
    mnemonic_phrase: String,
    subseed_index: u32,
    passphrase: Option<String>,
    federation_urls: Vec<String>,
    gap_limit: Option<u32>,
) -> FfiResult<FfiRestoredWallet> {
    parse_mnemonic_24(&mnemonic_phrase)?; // Before locking creates the folder.
    if subseed_index == 0 {
        return Err(CoreError::InvalidSubSeedIndex(0).into());
    }
    let dir_lock = lock_wallet_dir(&wallet_dir, true).await?;
    let restored = Wallet::restore_sub_seed_from_mnemonic(
        wallet_dir,
        network.into(),
        &mnemonic_phrase,
        subseed_index,
        passphrase,
        &federation_urls,
        gap_limit,
    )
    .await;
    let (wallet, summaries) = match restored {
        Ok(restored) => restored,
        Err(e) => {
            dir_lock.discard_if_unused();
            return Err(e.into());
        }
    };
    let ffi_wallet =
        tokio::task::spawn_blocking(move || Arc::new(FfiWallet::from_wallet(wallet, dir_lock)))
            .await
            .map_err(|e| FfiWalletError::Storage {
                detail: format!("wallet key derivation task panicked: {e}"),
            })?;
    Ok(FfiRestoredWallet {
        wallet: ffi_wallet,
        summaries: summaries.into_iter().map(Into::into).collect(),
    })
}

// ---------------------------------------------------------------------------
// Stateless Utility Functions (Offline UI Helpers)
// ---------------------------------------------------------------------------

/// Return `true` if a `wallet.json` file already exists inside `wallet_dir`.
#[uniffi::export]
pub fn wallet_exists(wallet_dir: String) -> bool {
    WalletStore::new(wallet_dir, None).exists()
}

/// Strictly decode and verify a `scashA...` bearer token offline (4-byte BLAKE3 checksum,
/// canonical LEB128 varints, amounts, lock descriptors) without mutating wallet state.
#[uniffi::export]
pub fn inspect_token(token: String) -> FfiResult<FfiTokenInfo> {
    let decoded = TokenV1::decode_string(token.trim())?;
    decoded.try_into()
}

/// Strictly validate a Scruple L1 address (Bech32m checksum + HRP match for `network`).
#[uniffi::export]
pub fn validate_address(address: String, network: FfiNetwork) -> FfiResult<FfiAddressInfo> {
    let net: Network = network.into();
    let trimmed = address.trim();
    let (version, hash, _is_bech32m) = parse_address_for_network(trimmed, net)?;
    Ok(FfiAddressInfo {
        address: trimmed.to_string(),
        network,
        version,
        is_multisig: version == ADDR_VERSION_MULTISIG_SQISIGN_L1,
        hash_hex: hex::encode(hash),
    })
}

/// Generate a fresh 24-word BIP-39 mnemonic phrase.
#[uniffi::export]
pub fn generate_mnemonic() -> FfiResult<String> {
    Ok(generate_mnemonic_24()?.to_string())
}

/// Return `true` if `phrase` is a valid 24-word BIP-39 mnemonic phrase.
#[uniffi::export]
pub fn validate_mnemonic(phrase: String) -> bool {
    parse_mnemonic_24(&phrase).is_ok()
}

/// Derive a SIP-0003 `xslsubA...` provisioning envelope from a 24-word BIP-39 mnemonic and
/// child slot `subseed_index` (`>= 1`). Refuses index `0`.
#[uniffi::export]
pub fn derive_sub_seed_token_from_mnemonic(
    mnemonic_phrase: String,
    subseed_index: u32,
) -> FfiResult<String> {
    let mnemonic = parse_mnemonic_24(&mnemonic_phrase)?;
    let master_seed = mnemonic_to_master_seed(&mnemonic, "");
    let sub_seed = derive_sub_seed(&master_seed, subseed_index)?;
    Ok(encode_sub_seed_token(subseed_index, &sub_seed)?.to_string())
}

/// Return `true` if `token` is a strictly valid SIP-0003 `xslsubA...` envelope (exact prefix,
/// 105-char length, canonical unpadded Base64url, valid 4-byte checksum, version 1, index >= 1,
/// non-zero 64-byte sub-seed; surrounding whitespace is rejected).
#[uniffi::export]
pub fn validate_sub_seed_token(token: String) -> bool {
    decode_sub_seed_token(&token).is_ok()
}

/// Strictly validate a SIP-0003 `xslsubA...` envelope offline and return non-secret metadata
/// (`version` and `subseed_index`) without ever exposing raw sub-seed bytes.
#[uniffi::export]
pub fn inspect_sub_seed_token(token: String) -> FfiResult<FfiSubSeedInfo> {
    let decoded = decode_sub_seed_token(&token)?;
    Ok(FfiSubSeedInfo {
        version: SUBSEED_TOKEN_VERSION_V1,
        subseed_index: decoded.subseed_index,
    })
}

/// Compute the BLAKE3 HTLC digest (`64-hex`) from a 32-byte preimage (`64-hex`).
#[uniffi::export]
pub fn compute_htlc_digest_hex(preimage_hex: String) -> FfiResult<String> {
    let preimage = parse_hash32_hex("preimage_hex", &preimage_hex)?;
    Ok(hex::encode(compute_htlc_digest(&preimage)))
}

/// Compute the Lightning-compatible SHA-256 HTLC digest (`64-hex`) from a 32-byte preimage
/// (`64-hex`): `SHA256(preimage_32)`.
#[uniffi::export]
pub fn compute_htlc_sha256_digest_hex(preimage_hex: String) -> FfiResult<String> {
    let preimage = parse_hash32_hex("preimage_hex", &preimage_hex)?;
    Ok(hex::encode(compute_htlc_sha256_digest(&preimage)))
}

/// Compute a raw BLAKE3-256 digest (`64-hex`) over arbitrary bytes.
#[uniffi::export]
pub fn blake3_hash_hex(data: Vec<u8>) -> String {
    hex::encode(blake3_hash(&data))
}

/// Derive a SIP-0002 §3.7 context-bound note secret (`64-hex`):
/// `BLAKE3("scruple-ecash-context-v1" || context_hash || u32_le(note_index) || salt)`.
#[uniffi::export]
pub fn compute_context_secret_hex(
    context_hash_hex: String,
    note_index: u32,
    salt_hex: String,
) -> FfiResult<String> {
    let context_hash = parse_hash32_hex("context_hash_hex", &context_hash_hex)?;
    let salt = parse_hash32_hex("salt_hex", &salt_hex)?;
    Ok(hex::encode(compute_context_secret(
        &context_hash,
        note_index,
        &salt,
    )))
}

/// Verify that every note `i` in a `scashA...` token has its 32-byte `secret` derived via
/// SIP-0002 §3.7 `scruple-ecash-context-v1` from `(context_hash_hex, i, salt_hex)`.
#[uniffi::export]
pub fn verify_token_context(
    token: String,
    context_hash_hex: String,
    salt_hex: String,
) -> FfiResult<bool> {
    let context_hash = parse_hash32_hex("context_hash_hex", &context_hash_hex)?;
    let salt = parse_hash32_hex("salt_hex", &salt_hex)?;
    let decoded = TokenV1::decode_string(token.trim())?;
    if decoded.notes.is_empty() {
        return Ok(false);
    }
    for (i, note) in decoded.notes.iter().enumerate() {
        let idx = u32::try_from(i).map_err(|_| FfiWalletError::InvalidArgument {
            detail: "note index overflow".into(),
        })?;
        let expected = compute_context_secret(&context_hash, idx, &salt);
        if note.secret != expected {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Return protocol constants (`GRAINS_PER_SCRUPLE = 100_000_000`, `DUST_FLOOR = 5_000`).
#[uniffi::export]
pub fn grains_per_scruple() -> u64 {
    GRAINS_PER_SCRUPLE
}

/// Return the Scruple L1 dust floor in grains (`5_000`).
#[uniffi::export]
pub fn dust_floor_grains() -> u64 {
    DUST_FLOOR
}
