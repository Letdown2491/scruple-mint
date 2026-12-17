use scruple_cash_core::{CoreError, MintQuoteState};
use thiserror::Error;

/// Unified error type for the SIP-0002 federation state machine, storage, L1 RPC, and vault custody.
#[derive(Debug, Error)]
pub enum FedError {
    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("L1 RPC error: {0}")]
    Rpc(String),

    #[error("invalid request: {0}")]
    InvalidRequest(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("merkle tree {0} has been pruned past sunset")]
    PrunedTree(u32),

    #[error("STARK proof verification failed: {0}")]
    StarkVerificationFailed(String),

    #[error("lock authorization verification failed: {0}")]
    LockVerificationFailed(String),

    #[error("mint claim authentication failed: {0}")]
    MintAuthFailed(String),

    #[error("invalid or expired anchor_root for tree {0}")]
    InvalidAnchorRoot(u32),

    #[error("nullifier already spent")]
    NullifierAlreadySpent,

    #[error("nullifier already locked in pending melt")]
    NullifierPending,

    #[error(
        "insufficient hot pool liquidity: required {required} grains, available {available} grains"
    )]
    InsufficientHotLiquidity { required: u64, available: u64 },

    #[error("isolated hot signer circuit breaker tripped: {0}")]
    CircuitBreakerTripped(String),

    #[error("vault policy violation: {0}")]
    PolicyViolation(String),

    #[error("guardian BFT quorum error: {0}")]
    Quorum(String),

    #[error("federation is in MIGRATING mode; new mint quotes are disabled")]
    FederationMigrating,

    #[error("quote has expired")]
    QuoteExpired,

    #[error("mint quote is not ready for issuance (state: {0:?})")]
    QuoteNotPaid(MintQuoteState),

    #[error("multisig QR/partial tx error: {0}")]
    MultisigQr(String),
}

impl FedError {
    /// Suggested HTTP status code for `scruple-mint-api` gateway responses.
    pub fn http_status_hint(&self) -> u16 {
        match self {
            Self::InvalidRequest(_)
            | Self::Core(_)
            | Self::StarkVerificationFailed(_)
            | Self::LockVerificationFailed(_)
            | Self::InvalidAnchorRoot(_)
            | Self::QuoteExpired
            | Self::MultisigQr(_) => 400,
            Self::MintAuthFailed(_) => 401,
            Self::NotFound(_) => 404,
            Self::Conflict(_)
            | Self::NullifierAlreadySpent
            | Self::NullifierPending
            | Self::QuoteNotPaid(_) => 409,
            Self::PrunedTree(_) => 410,
            Self::InsufficientHotLiquidity { .. }
            | Self::CircuitBreakerTripped(_)
            | Self::FederationMigrating
            | Self::PolicyViolation(_) => 503,
            Self::Storage(_) | Self::Rpc(_) | Self::Quorum(_) => 500,
        }
    }
}

pub type FedResult<T> = Result<T, FedError>;
