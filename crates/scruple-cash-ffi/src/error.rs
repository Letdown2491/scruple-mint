//! UniFFI-exported structured error type mapping `scruple-cash-wallet` errors.

use scruple_cash_core::CoreError;
use scruple_cash_wallet::{UnlockRequiredReason, WalletError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiUnlockRequiredReason {
    LockedToken,
    TreeRotated,
    PoolExhausted,
}

impl From<UnlockRequiredReason> for FfiUnlockRequiredReason {
    fn from(value: UnlockRequiredReason) -> Self {
        match value {
            UnlockRequiredReason::LockedToken => Self::LockedToken,
            UnlockRequiredReason::TreeRotated => Self::TreeRotated,
            UnlockRequiredReason::PoolExhausted => Self::PoolExhausted,
        }
    }
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiWalletError {
    #[error("core error: {detail}")]
    Core { detail: String },

    #[error("ZK STARK error: {detail}")]
    Zk { detail: String },

    #[error("storage error: {detail}")]
    Storage { detail: String },

    #[error("wallet encryption/decryption failed: {detail}")]
    Crypto { detail: String },

    #[error("network mismatch: expected {expected}, got {actual}")]
    NetworkMismatch { expected: String, actual: String },

    #[error("federation not joined: {federation_id}")]
    UnknownFederation { federation_id: String },

    #[error("federation identity verification failed: {detail}")]
    InvalidFederation { detail: String },

    #[error("ML-DSA-65 quorum attestation verification failed: {detail}")]
    InvalidAttestation { detail: String },

    #[error("invalid gateway response: {detail}")]
    InvalidResponse { detail: String },

    #[error("Merkle subtree verification failed: {detail}")]
    InvalidSubtree { detail: String },

    #[error(
        "soft balance cap exceeded for federation {federation_id}: current {current_grains} + incoming {incoming_grains} > cap {cap_grains} grains"
    )]
    SoftBalanceCapExceeded {
        federation_id: String,
        current_grains: u64,
        incoming_grains: u64,
        cap_grains: u64,
    },

    #[error("insufficient balance: need {needed} grains, available {available} grains")]
    InsufficientBalance { needed: u64, available: u64 },

    #[error("invalid argument: {detail}")]
    InvalidArgument { detail: String },

    #[error("HTLC error: {detail}")]
    Htlc { detail: String },

    #[error("HTTP transport / failover error: {detail}")]
    Transport { detail: String },

    #[error("gateway API error (HTTP {status}, code {code}): {detail}")]
    Api {
        status: u16,
        code: u32,
        detail: String,
    },

    #[error("timeout: {detail}")]
    Timeout { detail: String },

    // Last, so the error codes Kotlin already knows keep their values.
    #[error("wallet is already open: {wallet_dir}")]
    WalletInUse { wallet_dir: String },

    #[error("wallet unlock required ({reason:?}): {detail}")]
    UnlockRequired {
        reason: FfiUnlockRequiredReason,
        detail: String,
    },
}

impl From<WalletError> for FfiWalletError {
    fn from(err: WalletError) -> Self {
        match err {
            WalletError::Core(e) => Self::Core {
                detail: e.to_string(),
            },
            WalletError::Zk(e) => Self::Zk {
                detail: e.to_string(),
            },
            WalletError::Storage(detail) => Self::Storage { detail },
            WalletError::WalletInUse(wallet_dir) => Self::WalletInUse { wallet_dir },
            WalletError::UnlockRequired { reason, detail } => Self::UnlockRequired {
                reason: reason.into(),
                detail,
            },
            WalletError::Crypto(detail) => Self::Crypto { detail },
            WalletError::NetworkMismatch { expected, actual } => {
                Self::NetworkMismatch { expected, actual }
            }
            WalletError::UnknownFederation(federation_id) => {
                Self::UnknownFederation { federation_id }
            }
            WalletError::InvalidFederation(detail) => Self::InvalidFederation { detail },
            WalletError::InvalidAttestation(detail) => Self::InvalidAttestation { detail },
            WalletError::InvalidResponse(detail) => Self::InvalidResponse { detail },
            WalletError::InvalidSubtree(detail) => Self::InvalidSubtree { detail },
            WalletError::SoftBalanceCapExceeded {
                fed_id,
                current_grains,
                incoming_grains,
                cap_grains,
            } => Self::SoftBalanceCapExceeded {
                federation_id: fed_id,
                current_grains,
                incoming_grains,
                cap_grains,
            },
            WalletError::InsufficientBalance { needed, available } => {
                Self::InsufficientBalance { needed, available }
            }
            WalletError::InvalidArgument(detail) => Self::InvalidArgument { detail },
            WalletError::Htlc(detail) => Self::Htlc { detail },
            WalletError::Transport(detail) => Self::Transport { detail },
            WalletError::Api {
                status,
                code,
                detail,
            } => Self::Api {
                status,
                code,
                detail,
            },
            WalletError::Timeout(detail) => Self::Timeout { detail },
        }
    }
}

impl From<CoreError> for FfiWalletError {
    fn from(err: CoreError) -> Self {
        Self::Core {
            detail: err.to_string(),
        }
    }
}

pub type FfiResult<T> = Result<T, FfiWalletError>;
