//! Error types for `scruple-cash-wallet`.

use std::fmt;

use scruple_cash_core::CoreError;
use scruple_cash_zk::ZkError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Typed reason why a seedless prepared-receive operation requires unlocking the full wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UnlockRequiredReason {
    /// Incoming token carries a P2PK (`0x01`) or HTLC (`0x02`/`0x03`) lock requiring seed-derived SQIsign keys.
    LockedToken,
    /// Federation rotated `active_tree_id` since secrets were prepared; unlock to prepare for the new tree.
    TreeRotated,
    /// No unused prepared receive secrets remain for `(federation_id, active_tree_id)`.
    PoolExhausted,
}

impl fmt::Display for UnlockRequiredReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LockedToken => f.write_str("LOCKED_TOKEN"),
            Self::TreeRotated => f.write_str("TREE_ROTATED"),
            Self::PoolExhausted => f.write_str("POOL_EXHAUSTED"),
        }
    }
}

/// Unified error type for `scruple-cash-wallet` operations.
#[derive(Debug, Error)]
pub enum WalletError {
    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("ZK STARK error: {0}")]
    Zk(#[from] ZkError),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("wallet encryption/decryption failed: {0}")]
    Crypto(String),

    #[error("network mismatch: expected {expected}, got {actual}")]
    NetworkMismatch { expected: String, actual: String },

    #[error("federation not joined: {0}")]
    UnknownFederation(String),

    #[error("federation identity verification failed: {0}")]
    InvalidFederation(String),

    #[error("ML-DSA-65 quorum attestation verification failed: {0}")]
    InvalidAttestation(String),

    #[error("invalid gateway response: {0}")]
    InvalidResponse(String),

    #[error("Merkle subtree verification failed: {0}")]
    InvalidSubtree(String),

    #[error(
        "soft balance cap exceeded for federation {fed_id}: current {current_grains} + incoming {incoming_grains} > cap {cap_grains} grains"
    )]
    SoftBalanceCapExceeded {
        fed_id: String,
        current_grains: u64,
        incoming_grains: u64,
        cap_grains: u64,
    },

    #[error("insufficient balance: need {needed} grains, available {available} grains")]
    InsufficientBalance { needed: u64, available: u64 },

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("HTLC error: {0}")]
    Htlc(String),

    #[error("HTTP transport / failover error (all guardians failed): {0}")]
    Transport(String),

    #[error("gateway API error (HTTP {status}, code {code}): {detail}")]
    Api {
        status: u16,
        code: u32,
        detail: String,
    },

    #[error("timeout: {0}")]
    Timeout(String),

    // Last, so the variants before it keep their positions.
    #[error("wallet is already open: {0}")]
    WalletInUse(String),

    #[error("wallet unlock required ({reason}): {detail}")]
    UnlockRequired {
        reason: UnlockRequiredReason,
        detail: String,
    },
}

pub type WalletResult<T> = Result<T, WalletError>;
