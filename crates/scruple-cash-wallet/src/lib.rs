//! `scruple-cash-wallet` — 100% pure-Rust, 100% post-quantum multi-federation wallet SDK and CLI
//! for SIP-0002 Scruple eCash.

pub mod attest;
pub mod client;
pub mod error;
pub mod htlc;
pub mod prepared;
pub mod storage;
pub mod wallet;

pub use attest::{
    epoch_attestation_digest, verify_and_extract_subtree_path, verify_federation_info,
    verify_merkle_root_response, verify_mint_quote_sigs, verify_mint_response, verify_mldsa65_sig,
    verify_quorum_epoch_attestation, verify_swap_response, DOMAIN_EPOCH_ATTEST,
    MLDSA65_BFT_CONTEXT,
};
pub use client::FederationClient;
pub use error::{UnlockRequiredReason, WalletError, WalletResult};
pub use htlc::{
    cross_fed_htlc_swap, verify_htlc_locktime_margin, CrossFedHtlcSwapResult,
    MIN_HTLC_LOCKTIME_MARGIN_SECS,
};
pub use prepared::{
    PreparedFederationSnapshot, PreparedReceiveBundle, PreparedReceiveReceipt,
    PreparedReceiveRecoverySummary, PreparedReceiveSecret, PreparedReceiveStore,
    MAX_PREPARED_RECEIVE_SECRETS, PREPARED_RECEIVE_STATE_FILE,
};
pub use storage::{
    CompletedReceiveRecord, FederationRecord, HtlcSecretRecord, IssuedMintQuoteRef,
    PendingMeltRecord, PendingMintQuoteRecord, PendingOutputNote, PendingReceiveMode,
    PendingReceiveRecord, PendingSendRecord, ProvisionedSubSeedRecord, SentTokenRecord,
    SentTokenState, SubSeedSlotStatus, WalletData, WalletDirLock, WalletNote, WalletNoteState,
    WalletStore, DEFAULT_SOFT_BALANCE_CAP_GRAINS, WALLET_LOCK_FILE, WALLET_STATE_FILE,
};
pub use wallet::{
    build_padded_checkstate_batch, build_padded_restore_batch, FederationBalance, HtlcInvoice,
    HtlcPreimageStatus, MeltSubmission, RecoverySummary, RestoreSummary, SendResult, Wallet,
    CHECKSTATE_PADDING_MULTIPLE, MAX_REASONABLE_SWAP_FEE_GRAINS, RESTORE_PADDING_MULTIPLE,
    SUBTREE_BUCKET_HEIGHT, SUBTREE_BUCKET_SIZE, USER_LOCK_SQISIGN_ACCOUNT,
};
