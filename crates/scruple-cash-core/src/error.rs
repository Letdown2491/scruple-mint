use thiserror::Error;

/// Errors returned by `scruple-cash-core` primitives, codecs, locks, and validators.
#[derive(Debug, Error)]
pub enum CoreError {
    // --- Codec errors ---
    #[error("unexpected end of input")]
    UnexpectedEof,
    #[error("non-canonical varint encoding")]
    NonCanonicalVarint,
    #[error("varint overflow")]
    VarintOverflow,
    #[error("trailing bytes after decode: {0}")]
    TrailingBytes(usize),
    #[error("value out of bounds: {0}")]
    OutOfBounds(String),

    // --- Crypto / SQIsign errors ---
    #[error("invalid public key encoding")]
    InvalidPublicKey,
    #[error("invalid secret key encoding")]
    InvalidSecretKey,
    #[error("invalid signature encoding")]
    InvalidSignatureEncoding,
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("non-canonical SQIsign basis hint")]
    NonCanonicalHint,
    #[error("signing failed")]
    SigningFailed,
    #[error("invalid multisig parameters: {0}")]
    InvalidMultisigParams(String),

    // --- Address errors ---
    #[error("invalid Scruple address: {0}")]
    InvalidAddress(String),
    #[error("address network mismatch: {0}")]
    NetworkMismatch(String),

    // --- Note / Amount / Federation errors ---
    #[error("invalid note amount {0}: must satisfy 1 <= amount < 2^62")]
    InvalidAmount(u64),
    #[error("amount sum overflow")]
    AmountOverflow,
    #[error("invalid federation parameters: {0}")]
    InvalidFederation(String),
    #[error("duplicate note_id detected")]
    DuplicateNoteId,

    // --- Merkle tree errors ---
    #[error("merkle tree is full (capacity {0} reached)")]
    TreeFull(u32),
    #[error("leaf index {index} out of range (leaf_count = {leaf_count})")]
    LeafIndexOutOfRange { index: u32, leaf_count: u32 },
    #[error("invalid merkle path")]
    InvalidMerklePath,

    // --- Lock errors ---
    #[error("lock hash mismatch")]
    LockHashMismatch,
    #[error(
        "locktimelock not yet reached: epoch_timestamp {epoch_timestamp} < locktime {locktime}"
    )]
    LocktimeNotReached { epoch_timestamp: u64, locktime: u64 },
    #[error(
        "locktime expired for claim path: epoch_timestamp {epoch_timestamp} >= locktime {locktime}"
    )]
    LocktimeExpired { epoch_timestamp: u64, locktime: u64 },
    #[error("HTLC preimage mismatch")]
    HtlcPreimageMismatch,
    #[error("invalid lock descriptor: {0}")]
    InvalidLockDescriptor(String),

    // --- Token (scashA) codec errors ---
    #[error("invalid token prefix (expected 'scashA')")]
    InvalidTokenPrefix,
    #[error("invalid token base64 encoding: {0}")]
    InvalidTokenBase64(String),
    #[error("invalid token checksum")]
    InvalidTokenChecksum,
    #[error("unsupported token version {0}")]
    UnsupportedTokenVersion(u8),
    #[error("invalid token: {0}")]
    InvalidToken(String),

    // --- HD / Recovery hint errors ---
    #[error("invalid BIP-39 mnemonic: {0}")]
    InvalidMnemonic(String),
    #[error("recovery hint encryption failed")]
    HintEncryptionFailed,
    #[error("recovery hint decryption failed")]
    HintDecryptionFailed,
    #[error("HD counter exhausted")]
    CounterExhausted,

    // --- Sub-seed (xslsubA) errors ---
    #[error("invalid sub-seed index {0}: must be at least 1")]
    InvalidSubSeedIndex(u32),
    /// Never carries any part of the rejected input, which may be secret.
    #[error("invalid sub-seed token: {0}")]
    InvalidSubSeedToken(&'static str),
}

pub type CoreResult<T> = Result<T, CoreError>;
