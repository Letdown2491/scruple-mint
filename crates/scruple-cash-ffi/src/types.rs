//! UniFFI-exported data records and enums for the Scruple eCash Kotlin/JVM/Android SDK.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use scruple_cash_core::{
    compute_commitment, compute_note_id, compute_nullifier, CustodyMode, FederationInfo,
    FederationStatus, GuardianDescriptor, HtlcLock, HtlcSha256Lock, LockDescriptor, MeltQuote,
    MeltResponse, MeltSpeed, MeltState, MintQuote, MintQuoteState, MintResponse, Network,
    RetiredTreeInfo, SwapResponse, TokenV1, BEARER_LOCK_HASH,
};
use scruple_cash_wallet::{
    FederationBalance, FederationRecord, HtlcInvoice, HtlcPreimageStatus, MeltSubmission,
    PendingMeltRecord, PendingMintQuoteRecord, PendingReceiveRecord, PendingSendRecord,
    PreparedReceiveBundle, PreparedReceiveReceipt, PreparedReceiveRecoverySummary,
    ProvisionedSubSeedRecord, RecoverySummary, RestoreSummary, SendResult, SentTokenRecord,
    SentTokenState, SubSeedSlotStatus, WalletNote, WalletNoteState,
};

use crate::error::{FfiResult, FfiWalletError};
use crate::wallet::FfiWallet;

// ---------------------------------------------------------------------------
// Core Enums
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiNetwork {
    Mainnet,
    Testnet,
    Devnet,
}

impl From<FfiNetwork> for Network {
    fn from(value: FfiNetwork) -> Self {
        match value {
            FfiNetwork::Mainnet => Network::Mainnet,
            FfiNetwork::Testnet => Network::Testnet,
            FfiNetwork::Devnet => Network::Devnet,
        }
    }
}

impl From<Network> for FfiNetwork {
    fn from(value: Network) -> Self {
        match value {
            Network::Mainnet => FfiNetwork::Mainnet,
            Network::Testnet => FfiNetwork::Testnet,
            Network::Devnet => FfiNetwork::Devnet,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCustodyMode {
    FederatedXsl2Tiered,
    SingleNodeDev,
}

impl From<CustodyMode> for FfiCustodyMode {
    fn from(value: CustodyMode) -> Self {
        match value {
            CustodyMode::FederatedXsl2Tiered => Self::FederatedXsl2Tiered,
            CustodyMode::SingleNodeDev => Self::SingleNodeDev,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiFederationStatus {
    Active,
    Migrating,
}

impl From<FederationStatus> for FfiFederationStatus {
    fn from(value: FederationStatus) -> Self {
        match value {
            FederationStatus::Active => Self::Active,
            FederationStatus::Migrating => Self::Migrating,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiMintQuoteState {
    Unpaid,
    SeenMempool,
    Paid,
    Issued,
    Expired,
    DoubleSpendDetected,
}

impl From<MintQuoteState> for FfiMintQuoteState {
    fn from(value: MintQuoteState) -> Self {
        match value {
            MintQuoteState::Unpaid => Self::Unpaid,
            MintQuoteState::SeenMempool => Self::SeenMempool,
            MintQuoteState::Paid => Self::Paid,
            MintQuoteState::Issued => Self::Issued,
            MintQuoteState::Expired => Self::Expired,
            MintQuoteState::DoubleSpendDetected => Self::DoubleSpendDetected,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiMeltSpeed {
    Batched,
    Immediate,
}

impl From<FfiMeltSpeed> for MeltSpeed {
    fn from(value: FfiMeltSpeed) -> Self {
        match value {
            FfiMeltSpeed::Batched => MeltSpeed::Batched,
            FfiMeltSpeed::Immediate => MeltSpeed::Immediate,
        }
    }
}

impl From<MeltSpeed> for FfiMeltSpeed {
    fn from(value: MeltSpeed) -> Self {
        match value {
            MeltSpeed::Batched => FfiMeltSpeed::Batched,
            MeltSpeed::Immediate => FfiMeltSpeed::Immediate,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiMeltState {
    Unpaid,
    Pending,
    AwaitingRefill,
    Broadcast,
    Confirmed,
    Refunded,
    Expired,
}

impl From<MeltState> for FfiMeltState {
    fn from(value: MeltState) -> Self {
        match value {
            MeltState::Unpaid => Self::Unpaid,
            MeltState::Pending => Self::Pending,
            MeltState::AwaitingRefill => Self::AwaitingRefill,
            MeltState::Broadcast => Self::Broadcast,
            MeltState::Confirmed => Self::Confirmed,
            MeltState::Refunded => Self::Refunded,
            MeltState::Expired => Self::Expired,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiNoteState {
    Unspent,
    PendingSend { request_id: String },
    PendingMelt { quote_id: String },
    Spent,
}

impl From<&WalletNoteState> for FfiNoteState {
    fn from(value: &WalletNoteState) -> Self {
        match value {
            WalletNoteState::Unspent => Self::Unspent,
            WalletNoteState::PendingSend { request_id } => Self::PendingSend {
                request_id: request_id.clone(),
            },
            WalletNoteState::PendingMelt { quote_id } => Self::PendingMelt {
                quote_id: quote_id.clone(),
            },
            WalletNoteState::Spent => Self::Spent,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSentTokenState {
    Unclaimed,
    ClaimedByRecipient,
    ReclaimedBySelf,
}

impl From<SentTokenState> for FfiSentTokenState {
    fn from(value: SentTokenState) -> Self {
        match value {
            SentTokenState::Unclaimed => Self::Unclaimed,
            SentTokenState::ClaimedByRecipient => Self::ClaimedByRecipient,
            SentTokenState::ReclaimedBySelf => Self::ReclaimedBySelf,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiTokenLockInfo {
    Bearer,
    P2pk {
        receiver_pk_hex: String,
        locktime: u64,
        refund_pk_hex: String,
    },
    Htlc {
        htlc_digest_hex: String,
        receiver_pk_hex: String,
        locktime: u64,
        refund_pk_hex: String,
    },
    HtlcSha256 {
        htlc_digest_hex: String,
        receiver_pk_hex: String,
        locktime: u64,
        refund_pk_hex: String,
    },
}

// ---------------------------------------------------------------------------
// Federation & Balance Records
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiGuardianInfo {
    pub guardian_id: u8,
    pub name: String,
    pub url: String,
}

impl From<&GuardianDescriptor> for FfiGuardianInfo {
    fn from(g: &GuardianDescriptor) -> Self {
        Self {
            guardian_id: g.guardian_id,
            name: g.name.clone(),
            url: g.url.clone(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiRetiredTreeInfo {
    pub tree_id: u32,
    pub leaf_count: u32,
    pub retired_at_epoch: u64,
    pub sunset_unix: u64,
}

impl From<&RetiredTreeInfo> for FfiRetiredTreeInfo {
    fn from(t: &RetiredTreeInfo) -> Self {
        Self {
            tree_id: t.tree_id,
            leaf_count: t.leaf_count,
            retired_at_epoch: t.retired_at_epoch,
            sunset_unix: t.sunset_unix,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiFederationInfo {
    pub federation_id: String,
    pub network: FfiNetwork,
    pub suite_id: u8,
    pub status: FfiFederationStatus,
    pub migration_target_fed_id: Option<String>,
    pub migration_deadline_unix: Option<u64>,
    pub custody_mode: FfiCustodyMode,
    pub threshold: u8,
    pub guardians_total: u8,
    pub guardians: Vec<FfiGuardianInfo>,
    pub active_tree_id: u32,
    pub retired_trees: Vec<FfiRetiredTreeInfo>,
    pub swap_fee_grains: u64,
    pub min_melt_fee_reserve_grains: u64,
    pub min_mint_grains: u64,
    pub max_mint_grains: u64,
    pub min_melt_grains: u64,
    pub max_melt_grains: u64,
    pub standard_confirmations: u64,
    pub melt_batch_interval_secs: u64,
    pub melt_timeout_secs: u64,
    pub epoch_id: u64,
    pub epoch_timestamp: u64,
    pub supported_lock_tags: Vec<u8>,
    pub htlc_preimage_disclosure: bool,
}

impl From<&FederationInfo> for FfiFederationInfo {
    fn from(info: &FederationInfo) -> Self {
        Self {
            federation_id: hex::encode(info.federation_id),
            network: info.network.into(),
            suite_id: info.suite_id,
            status: info.status.into(),
            migration_target_fed_id: info.migration_target_fed_id.map(hex::encode),
            migration_deadline_unix: info.migration_deadline_unix,
            custody_mode: info.custody.mode.into(),
            threshold: info.custody.threshold,
            guardians_total: info.custody.guardians_total,
            guardians: info.custody.guardians.iter().map(Into::into).collect(),
            active_tree_id: info.trees.active_tree_id,
            retired_trees: info.trees.retired_trees.iter().map(Into::into).collect(),
            swap_fee_grains: info.fees.swap_fee_grains,
            min_melt_fee_reserve_grains: info.fees.min_melt_fee_reserve_grains,
            min_mint_grains: info.limits.min_mint_grains,
            max_mint_grains: info.limits.max_mint_grains,
            min_melt_grains: info.limits.min_melt_grains,
            max_melt_grains: info.limits.max_melt_grains,
            standard_confirmations: info.l1_policy.standard_confirmations,
            melt_batch_interval_secs: info.l1_policy.melt_batch_interval_secs,
            melt_timeout_secs: info.l1_policy.melt_timeout_secs,
            epoch_id: info.epoch_id,
            epoch_timestamp: info.epoch_timestamp,
            supported_lock_tags: info.effective_supported_lock_tags(),
            htlc_preimage_disclosure: info.htlc_preimage_disclosure,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiFederationSummary {
    pub info: FfiFederationInfo,
    pub guardian_urls: Vec<String>,
    pub soft_balance_cap_grains: u64,
    pub last_attested_epoch_id: u64,
    pub last_attested_epoch_timestamp: u64,
}

impl From<&FederationRecord> for FfiFederationSummary {
    fn from(rec: &FederationRecord) -> Self {
        Self {
            info: (&rec.info).into(),
            guardian_urls: rec.guardian_urls.clone(),
            soft_balance_cap_grains: rec.soft_balance_cap_grains,
            last_attested_epoch_id: rec.last_attested_epoch_id,
            last_attested_epoch_timestamp: rec.last_attested_epoch_timestamp,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiFederationBalance {
    pub federation_id: String,
    pub network: FfiNetwork,
    pub unspent_grains: u64,
    pub pending_send_grains: u64,
    pub unclaimed_sent_grains: u64,
    pub pending_melt_grains: u64,
    pub soft_balance_cap_grains: u64,
    pub unspent_note_count: u64,
    pub retired_tree_note_count: u64,
    pub retired_tree_grains: u64,
    pub guardian_urls: Vec<String>,
}

impl From<FederationBalance> for FfiFederationBalance {
    fn from(b: FederationBalance) -> Self {
        Self {
            federation_id: b.federation_id,
            network: b.network.into(),
            unspent_grains: b.unspent_grains,
            pending_send_grains: b.pending_send_grains,
            unclaimed_sent_grains: b.unclaimed_sent_grains,
            pending_melt_grains: b.pending_melt_grains,
            soft_balance_cap_grains: b.soft_balance_cap_grains,
            unspent_note_count: b.unspent_note_count as u64,
            retired_tree_note_count: b.retired_tree_note_count as u64,
            retired_tree_grains: b.retired_tree_grains,
            guardian_urls: b.guardian_urls,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiWalletNote {
    pub id: String,
    pub federation_id: String,
    pub tree_id: u32,
    pub leaf_index: u32,
    pub amount_grains: u64,
    pub is_hd_derived: bool,
    pub state: FfiNoteState,
}

impl From<&WalletNote> for FfiWalletNote {
    fn from(n: &WalletNote) -> Self {
        Self {
            id: n.id.clone(),
            federation_id: hex::encode(n.fed_id),
            tree_id: n.tree_id,
            leaf_index: n.leaf_index,
            amount_grains: n.amount,
            is_hd_derived: n.hd_counter.is_some(),
            state: (&n.state).into(),
        }
    }
}

// ---------------------------------------------------------------------------
// Mint / Send / Receive / Melt Records
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMintQuote {
    pub quote_id: String,
    pub federation_id: Option<String>,
    pub address: String,
    pub amount_grains: u64,
    pub credited_grains: u64,
    pub confirmations: u64,
    pub required_confirmations: u64,
    pub state: FfiMintQuoteState,
    pub expiry_unix: u64,
    pub monitor_until_unix: u64,
    pub l1_txid: Option<String>,
    pub additional_quote_ids: Vec<String>,
}

impl FfiMintQuote {
    pub fn from_quote(q: &MintQuote, federation_id: Option<String>) -> Self {
        Self {
            quote_id: q.quote_id.clone(),
            federation_id,
            address: q.address.clone(),
            amount_grains: q.amount_grains,
            credited_grains: q.credited_grains,
            confirmations: q.confirmations,
            required_confirmations: q.required_confirmations,
            state: q.state.into(),
            expiry_unix: q.expiry_unix,
            monitor_until_unix: q.monitor_until_unix,
            l1_txid: q.l1_txid.map(hex::encode),
            additional_quote_ids: q.additional_quote_ids.clone(),
        }
    }
}

impl From<&PendingMintQuoteRecord> for FfiMintQuote {
    fn from(rec: &PendingMintQuoteRecord) -> Self {
        Self::from_quote(&rec.quote, Some(hex::encode(rec.fed_id)))
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMintResult {
    pub note: FfiWalletNote,
    pub quote_id: String,
    pub tree_id: u32,
    pub leaf_indices: Vec<u32>,
    pub new_root_hex: String,
    pub epoch_id: u64,
    pub epoch_timestamp: u64,
}

impl FfiMintResult {
    pub fn new(note: &WalletNote, resp: &MintResponse) -> Self {
        Self {
            note: note.into(),
            quote_id: resp.quote_id.clone(),
            tree_id: resp.tree_id,
            leaf_indices: resp.leaf_indices.clone(),
            new_root_hex: hex::encode(resp.new_root),
            epoch_id: resp.epoch_id,
            epoch_timestamp: resp.epoch_timestamp,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSwapReceipt {
    pub request_id: String,
    pub out_tree_id: u32,
    pub leaf_indices: Vec<u32>,
    pub new_root_hex: String,
    pub epoch_id: u64,
    pub epoch_timestamp: u64,
}

impl From<&SwapResponse> for FfiSwapReceipt {
    fn from(r: &SwapResponse) -> Self {
        Self {
            request_id: r.request_id.clone(),
            out_tree_id: r.out_tree_id,
            leaf_indices: r.leaf_indices.clone(),
            new_root_hex: hex::encode(r.new_root),
            epoch_id: r.epoch_id,
            epoch_timestamp: r.epoch_timestamp,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSendResult {
    pub sent_id: String,
    pub token: String,
    pub amount_grains: u64,
    pub fee_grains: u64,
    pub change_grains: u64,
    pub swap: FfiSwapReceipt,
}

impl From<SendResult> for FfiSendResult {
    fn from(s: SendResult) -> Self {
        Self {
            sent_id: s.sent_id,
            token: s.token,
            amount_grains: s.amount_grains,
            fee_grains: s.fee_grains,
            change_grains: s.change_grains,
            swap: (&s.swap).into(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSentToken {
    pub id: String,
    pub federation_id: String,
    pub tree_id: u32,
    pub leaf_index: u32,
    pub amount_grains: u64,
    pub fee_grains: u64,
    pub memo: String,
    pub token: String,
    pub created_unix: u64,
    pub state: FfiSentTokenState,
    pub has_lock_descriptor: bool,
}

impl From<&SentTokenRecord> for FfiSentToken {
    fn from(r: &SentTokenRecord) -> Self {
        Self {
            id: r.id.clone(),
            federation_id: hex::encode(r.fed_id),
            tree_id: r.tree_id,
            leaf_index: r.leaf_index,
            amount_grains: r.amount_grains,
            fee_grains: r.fee_grains,
            memo: r.memo.clone(),
            token: r.token.clone(),
            created_unix: r.created_unix,
            state: r.state.into(),
            has_lock_descriptor: r.has_lock_descriptor,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiReceiveResult {
    pub note: FfiWalletNote,
    pub swap: FfiSwapReceipt,
}

impl FfiReceiveResult {
    pub fn new(note: &WalletNote, resp: &SwapResponse) -> Self {
        Self {
            note: note.into(),
            swap: resp.into(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMeltQuote {
    pub quote_id: String,
    pub address: String,
    pub amount_grains: u64,
    pub fee_reserve_grains: u64,
    pub speed: FfiMeltSpeed,
    pub state: FfiMeltState,
    pub expiry_unix: u64,
    pub l1_txid: Option<String>,
    pub confirmations: u64,
    pub required_confirmations: u64,
    pub change_leaf_indices: Vec<u32>,
    pub refund_leaf_index: Option<u32>,
}

impl From<&MeltQuote> for FfiMeltQuote {
    fn from(q: &MeltQuote) -> Self {
        Self {
            quote_id: q.quote_id.clone(),
            address: q.address.clone(),
            amount_grains: q.amount_grains,
            fee_reserve_grains: q.fee_reserve_grains,
            speed: q.speed.into(),
            state: q.state.into(),
            expiry_unix: q.expiry_unix,
            l1_txid: q.l1_txid.map(hex::encode),
            confirmations: q.confirmations,
            required_confirmations: q.required_confirmations,
            change_leaf_indices: q.change_leaf_indices.clone(),
            refund_leaf_index: q.refund_leaf_index,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMeltResponse {
    pub request_id: String,
    pub quote_id: String,
    pub state: FfiMeltState,
    pub l1_txid: Option<String>,
    pub confirmations: u64,
    pub required_confirmations: u64,
    pub change_leaf_indices: Vec<u32>,
    pub refund_leaf_index: Option<u32>,
    pub epoch_id: u64,
    pub epoch_timestamp: u64,
}

impl From<&MeltResponse> for FfiMeltResponse {
    fn from(r: &MeltResponse) -> Self {
        Self {
            request_id: r.request_id.clone(),
            quote_id: r.quote_id.clone(),
            state: r.state.into(),
            l1_txid: r.l1_txid.map(hex::encode),
            confirmations: r.confirmations,
            required_confirmations: r.required_confirmations,
            change_leaf_indices: r.change_leaf_indices.clone(),
            refund_leaf_index: r.refund_leaf_index,
            epoch_id: r.epoch_id,
            epoch_timestamp: r.epoch_timestamp,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMeltSubmission {
    pub quote: FfiMeltQuote,
    pub response: FfiMeltResponse,
    pub melt_amount_grains: u64,
    pub fee_reserve_grains: u64,
    pub change_grains: u64,
}

impl From<MeltSubmission> for FfiMeltSubmission {
    fn from(m: MeltSubmission) -> Self {
        Self {
            quote: (&m.quote).into(),
            response: (&m.response).into(),
            melt_amount_grains: m.melt_amount_grains,
            fee_reserve_grains: m.fee_reserve_grains,
            change_grains: m.change_grains,
        }
    }
}

// ---------------------------------------------------------------------------
// Pending Operations & Wallet Snapshot
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPendingSend {
    pub request_id: String,
    pub federation_id: String,
    pub recipient_amount_grains: u64,
    pub change_amount_grains: u64,
    pub fee_grains: u64,
    pub memo: String,
}

impl From<&PendingSendRecord> for FfiPendingSend {
    fn from(r: &PendingSendRecord) -> Self {
        Self {
            request_id: r.request_id.clone(),
            federation_id: hex::encode(r.fed_id),
            recipient_amount_grains: r.recipient_amount,
            change_amount_grains: r.change_amount,
            fee_grains: r.fee_grains,
            memo: r.memo.clone(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPendingReceive {
    pub request_id: String,
    pub token: String,
    pub out_amount_grains: u64,
    pub fee_grains: u64,
}

impl From<&PendingReceiveRecord> for FfiPendingReceive {
    fn from(r: &PendingReceiveRecord) -> Self {
        Self {
            request_id: r.request_id.clone(),
            token: r.token_str.clone(),
            out_amount_grains: r.out_amount,
            fee_grains: r.fee_grains,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPendingMelt {
    pub quote_id: String,
    pub request_id: String,
    pub federation_id: String,
    pub target_address: String,
    pub amount_grains: u64,
    pub fee_reserve_grains: u64,
    pub submitted: bool,
    pub state: FfiMeltState,
    pub l1_txid: Option<String>,
}

impl From<&PendingMeltRecord> for FfiPendingMelt {
    fn from(r: &PendingMeltRecord) -> Self {
        Self {
            quote_id: r.quote_id.clone(),
            request_id: r.request_id.clone(),
            federation_id: hex::encode(r.fed_id),
            target_address: r.target_address.clone(),
            amount_grains: r.amount_grains,
            fee_reserve_grains: r.fee_reserve_grains,
            submitted: r.submitted,
            state: r.state.into(),
            l1_txid: r.l1_txid.map(hex::encode),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSubSeedSlotStatus {
    Active,
    Retired,
    Compromised,
}

impl From<SubSeedSlotStatus> for FfiSubSeedSlotStatus {
    fn from(value: SubSeedSlotStatus) -> Self {
        match value {
            SubSeedSlotStatus::Active => Self::Active,
            SubSeedSlotStatus::Retired => Self::Retired,
            SubSeedSlotStatus::Compromised => Self::Compromised,
        }
    }
}

impl From<FfiSubSeedSlotStatus> for SubSeedSlotStatus {
    fn from(value: FfiSubSeedSlotStatus) -> Self {
        match value {
            FfiSubSeedSlotStatus::Active => Self::Active,
            FfiSubSeedSlotStatus::Retired => Self::Retired,
            FfiSubSeedSlotStatus::Compromised => Self::Compromised,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSubSeedInfo {
    pub version: u8,
    pub subseed_index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiProvisionedSubSeedRecord {
    pub subseed_index: u32,
    pub label: String,
    pub created_unix: u64,
    pub status: FfiSubSeedSlotStatus,
}

impl From<&ProvisionedSubSeedRecord> for FfiProvisionedSubSeedRecord {
    fn from(r: &ProvisionedSubSeedRecord) -> Self {
        Self {
            subseed_index: r.subseed_index,
            label: r.label.clone(),
            created_unix: r.created_unix,
            status: r.status.into(),
        }
    }
}

impl From<ProvisionedSubSeedRecord> for FfiProvisionedSubSeedRecord {
    fn from(r: ProvisionedSubSeedRecord) -> Self {
        Self {
            subseed_index: r.subseed_index,
            label: r.label,
            created_unix: r.created_unix,
            status: r.status.into(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiProvisionedSubSeed {
    pub subseed_index: u32,
    pub token: String,
    pub label: String,
}

impl fmt::Debug for FfiProvisionedSubSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiProvisionedSubSeed")
            .field("subseed_index", &self.subseed_index)
            .field("label", &self.label)
            .field("token", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiWalletSnapshot {
    pub network: FfiNetwork,
    pub sqisign_pubkey_hex: String,
    pub total_unspent_grains: u64,
    pub total_pending_send_grains: u64,
    pub total_unclaimed_sent_grains: u64,
    pub total_pending_melt_grains: u64,
    pub total_retired_tree_grains: u64,
    pub federations: Vec<FfiFederationSummary>,
    pub balances: Vec<FfiFederationBalance>,
    pub notes: Vec<FfiWalletNote>,
    pub sent_tokens: Vec<FfiSentToken>,
    pub pending_mints: Vec<FfiMintQuote>,
    pub pending_sends: Vec<FfiPendingSend>,
    pub pending_receives: Vec<FfiPendingReceive>,
    pub pending_melts: Vec<FfiPendingMelt>,
    pub is_sub_seed: bool,
    pub subseed_index: Option<u32>,
}

// ---------------------------------------------------------------------------
// Recovery, Restore, HTLC, Lifecycle Results
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiRecoverySummary {
    pub recovered_sends: Vec<FfiSendResult>,
    pub recovered_mints: Vec<String>,
    pub recovered_receives: Vec<String>,
    pub recovered_melts: Vec<String>,
    pub errors: Vec<String>,
}

impl From<RecoverySummary> for FfiRecoverySummary {
    fn from(s: RecoverySummary) -> Self {
        Self {
            recovered_sends: s.recovered_sends.into_iter().map(Into::into).collect(),
            recovered_mints: s.recovered_mints,
            recovered_receives: s.recovered_receives,
            recovered_melts: s.recovered_melts,
            errors: s.errors,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiRestoreSummary {
    pub federation_id: String,
    pub trees_scanned: Vec<u32>,
    pub total_hints_found: u64,
    pub unspent_notes_restored: u64,
    pub restored_balance_grains: u64,
    pub unclaimed_sent_tokens_restored: u64,
    pub unclaimed_sent_grains: u64,
    pub next_counters: HashMap<u32, u32>,
}

impl From<RestoreSummary> for FfiRestoreSummary {
    fn from(s: RestoreSummary) -> Self {
        Self {
            federation_id: s.federation_id,
            trees_scanned: s.trees_scanned,
            total_hints_found: s.total_hints_found as u64,
            unspent_notes_restored: s.unspent_notes_restored as u64,
            restored_balance_grains: s.restored_balance_grains,
            unclaimed_sent_tokens_restored: s.unclaimed_sent_tokens_restored as u64,
            unclaimed_sent_grains: s.unclaimed_sent_grains,
            next_counters: s.next_counters.into_iter().collect(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiHtlcInvoice {
    pub amount_grains: u64,
    pub htlc_digest_hex: String,
    pub receiver_pk_hex: String,
    pub preimage_hex: String,
}

impl FfiHtlcInvoice {
    pub fn new(invoice: HtlcInvoice, preimage: [u8; 32]) -> Self {
        Self {
            amount_grains: invoice.amount_grains,
            htlc_digest_hex: invoice.htlc_digest_hex,
            receiver_pk_hex: invoice.receiver_pk_hex,
            preimage_hex: hex::encode(preimage),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiHtlcNoteResult {
    pub send: FfiSendResult,
    pub htlc_digest_hex: String,
    pub receiver_pk_hex: String,
    pub refund_pk_hex: String,
    pub locktime: u64,
}

impl FfiHtlcNoteResult {
    pub fn new(send: SendResult, lock: HtlcLock) -> Self {
        Self {
            send: send.into(),
            htlc_digest_hex: hex::encode(lock.htlc_digest),
            receiver_pk_hex: hex::encode(lock.receiver_pk),
            refund_pk_hex: hex::encode(lock.refund_pk),
            locktime: lock.locktime,
        }
    }

    pub fn new_sha256(send: SendResult, lock: HtlcSha256Lock) -> Self {
        Self {
            send: send.into(),
            htlc_digest_hex: hex::encode(lock.htlc_digest),
            receiver_pk_hex: hex::encode(lock.receiver_pk),
            refund_pk_hex: hex::encode(lock.refund_pk),
            locktime: lock.locktime,
        }
    }
}

/// What a federation says about an HTLC note, and its preimage once the receiver has claimed it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiHtlcPreimageStatus {
    Unspent,
    Pending,
    Claimed { preimage_hex: String },
    SpentWithoutPreimage,
    Pruned,
}

impl From<HtlcPreimageStatus> for FfiHtlcPreimageStatus {
    fn from(value: HtlcPreimageStatus) -> Self {
        match value {
            HtlcPreimageStatus::Unspent => Self::Unspent,
            HtlcPreimageStatus::Pending => Self::Pending,
            HtlcPreimageStatus::Claimed { preimage } => Self::Claimed {
                preimage_hex: hex::encode(preimage),
            },
            HtlcPreimageStatus::SpentWithoutPreimage => Self::SpentWithoutPreimage,
            HtlcPreimageStatus::Pruned => Self::Pruned,
        }
    }
}

#[derive(uniffi::Record)]
pub struct FfiCreatedWallet {
    pub wallet: Arc<FfiWallet>,
    pub mnemonic: String,
}

#[derive(uniffi::Record)]
pub struct FfiRestoredWallet {
    pub wallet: Arc<FfiWallet>,
    pub summaries: Vec<FfiRestoreSummary>,
}

// ---------------------------------------------------------------------------
// Offline Token & Address Inspection
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTokenNoteInfo {
    pub tree_id: u32,
    pub leaf_index: u32,
    pub amount_grains: u64,
    pub lock: FfiTokenLockInfo,
    pub commitment_hex: String,
    pub nullifier_hex: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTokenInfo {
    pub version: u8,
    pub suite_id: u8,
    pub federation_id: String,
    pub gateway_url: String,
    pub memo: String,
    pub total_amount_grains: u64,
    pub note_count: u32,
    pub notes: Vec<FfiTokenNoteInfo>,
}

impl TryFrom<TokenV1> for FfiTokenInfo {
    type Error = FfiWalletError;

    fn try_from(tok: TokenV1) -> FfiResult<Self> {
        let mut total: u64 = 0;
        let mut notes = Vec::with_capacity(tok.notes.len());
        for n in &tok.notes {
            total = total
                .checked_add(n.amount)
                .ok_or_else(|| FfiWalletError::InvalidArgument {
                    detail: "token note amount overflow".into(),
                })?;
            let (lock, lock_hash) = match &n.lock_desc {
                None => (FfiTokenLockInfo::Bearer, BEARER_LOCK_HASH),
                Some(bytes) => {
                    let desc = LockDescriptor::from_bytes(bytes)?;
                    let lh = desc.lock_hash();
                    let info = match desc {
                        LockDescriptor::P2pk(p) => FfiTokenLockInfo::P2pk {
                            receiver_pk_hex: hex::encode(p.receiver_pk),
                            locktime: p.locktime,
                            refund_pk_hex: hex::encode(p.refund_pk),
                        },
                        LockDescriptor::Htlc(h) => FfiTokenLockInfo::Htlc {
                            htlc_digest_hex: hex::encode(h.htlc_digest),
                            receiver_pk_hex: hex::encode(h.receiver_pk),
                            locktime: h.locktime,
                            refund_pk_hex: hex::encode(h.refund_pk),
                        },
                        LockDescriptor::HtlcSha256(h) => FfiTokenLockInfo::HtlcSha256 {
                            htlc_digest_hex: hex::encode(h.htlc_digest),
                            receiver_pk_hex: hex::encode(h.receiver_pk),
                            locktime: h.locktime,
                            refund_pk_hex: hex::encode(h.refund_pk),
                        },
                    };
                    (info, lh)
                }
            };
            let note_id = compute_note_id(&n.secret);
            let cm = compute_commitment(&tok.fed_id, n.tree_id, n.amount, &lock_hash, &note_id)?;
            let nf = compute_nullifier(&tok.fed_id, n.tree_id, &cm, &n.secret);
            notes.push(FfiTokenNoteInfo {
                tree_id: n.tree_id,
                leaf_index: n.leaf_index,
                amount_grains: n.amount,
                lock,
                commitment_hex: hex::encode(cm),
                nullifier_hex: hex::encode(nf),
            });
        }
        Ok(Self {
            version: tok.version,
            suite_id: tok.suite_id,
            federation_id: hex::encode(tok.fed_id),
            gateway_url: tok.gateway_url,
            memo: tok.memo,
            total_amount_grains: total,
            note_count: notes.len() as u32,
            notes,
        })
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAddressInfo {
    pub address: String,
    pub network: FfiNetwork,
    pub version: u8,
    pub is_multisig: bool,
    pub hash_hex: String,
}

// ---------------------------------------------------------------------------
// SIP-0002 §3.6 Prepared Receive Secrets (Seedless Bearer Receive)
// ---------------------------------------------------------------------------

#[derive(Clone, uniffi::Record)]
pub struct FfiPreparedReceiveBundle {
    pub federation_id: String,
    pub tree_id: u32,
    pub secret_count: u32,
    pub bundle_json: String,
}

impl fmt::Debug for FfiPreparedReceiveBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPreparedReceiveBundle")
            .field("federation_id", &self.federation_id)
            .field("tree_id", &self.tree_id)
            .field("secret_count", &self.secret_count)
            .field("bundle_json", &"<redacted>")
            .finish()
    }
}

impl FfiPreparedReceiveBundle {
    pub fn try_from_bundle(bundle: &PreparedReceiveBundle) -> FfiResult<Self> {
        let json = bundle.to_json_zeroizing()?;
        Ok(Self {
            federation_id: hex::encode(bundle.federation.info.federation_id),
            tree_id: bundle.federation.info.trees.active_tree_id,
            secret_count: bundle.secrets.len() as u32,
            bundle_json: json.to_string(),
        })
    }
}

#[derive(Clone, uniffi::Record)]
pub struct FfiPreparedReceiveReceipt {
    pub id: String,
    pub note: FfiWalletNote,
    pub swap: FfiSwapReceipt,
    pub counter: u32,
    pub in_tree_id: u32,
    pub receipt_json: String,
}

impl fmt::Debug for FfiPreparedReceiveReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPreparedReceiveReceipt")
            .field("id", &self.id)
            .field("note", &self.note)
            .field("counter", &self.counter)
            .field("in_tree_id", &self.in_tree_id)
            .field("receipt_json", &"<redacted>")
            .finish()
    }
}

impl FfiPreparedReceiveReceipt {
    pub fn try_from_receipt(receipt: &PreparedReceiveReceipt) -> FfiResult<Self> {
        let json = receipt.to_json_zeroizing()?;
        Ok(Self {
            id: receipt.id.clone(),
            note: (&receipt.note).into(),
            swap: (&receipt.swap_response).into(),
            counter: receipt.counter,
            in_tree_id: receipt.in_tree_id,
            receipt_json: json.to_string(),
        })
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPreparedRecoverySummary {
    pub recovered_receipts: Vec<FfiPreparedReceiveReceipt>,
    pub errors: Vec<String>,
    pub abandoned_keys: Vec<String>,
}

impl FfiPreparedRecoverySummary {
    pub fn try_from_summary(summary: &PreparedReceiveRecoverySummary) -> FfiResult<Self> {
        let mut receipts = Vec::with_capacity(summary.recovered_receipts.len());
        for r in &summary.recovered_receipts {
            receipts.push(FfiPreparedReceiveReceipt::try_from_receipt(r)?);
        }
        Ok(Self {
            recovered_receipts: receipts,
            errors: summary.errors.clone(),
            abandoned_keys: summary.abandoned_keys.clone(),
        })
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiImportedPreparedNote {
    pub receipt_id: String,
    pub note: FfiWalletNote,
    pub inserted: bool,
}
