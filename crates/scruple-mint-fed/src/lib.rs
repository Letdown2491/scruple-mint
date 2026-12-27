//! `scruple-mint-fed` — 100% pure-Rust, 100% post-quantum BFT federation state machine,
//! ACID `redb` storage, Hot/Cold tiered `xsl2:` vault custody, confirmation-gated atomic
//! L1 melt coordinator, and Scruple L1 JSON-RPC client for SIP-0002 Scruple eCash.

pub mod bft;
pub mod distributed;
pub mod engine;
pub mod error;
pub mod l1_tx;
pub mod rpc_client;
pub mod storage;
pub mod vault;

pub use bft::{
    verify_mldsa65_signature, ConsensusClock, EpochAttestation, GuardianBftKeypair, GuardianQuorum,
    ScrupleCashZkVerifier, StarkVerifier, SwapMeltStatement, TestDigestStarkVerifier,
    DEFAULT_MAX_CLOCK_STEP_SECS, DOMAIN_EPOCH_ATTEST, MLDSA65_BFT_CONTEXT, MLDSA65_PK_LEN,
    MLDSA65_SIG_LEN, MLDSA65_SK_LEN,
};
pub use distributed::{
    b64_bytes, b64_opt_bytes, bft_msg_digest, clock_sample_digest, compute_epoch_chain_hash,
    genesis_epoch_hash, verify_view_change_quorum, BftAction, BftActionOutcome, BftLogEntry,
    BftProposal, BftReplicaState, CommitQc, CommitVote, DepositObservation,
    FastConfReorgObservation, GovernanceActionKind, GovernanceActionSpec, GovernanceBundle,
    GovernanceCert, GovernanceSig, MeltPartialSig, PreCommitQc, PreCommitRequest, PreCommitVote,
    PrepareQc, PrepareVote, TxConfirmObservation, VerifiedHighQc, ViewChangeMsg, BFT_TAG_ACTION,
    BFT_TAG_CLOCK_SAMPLE, BFT_TAG_COMMIT_VOTE, BFT_TAG_DEPOSIT_OBS, BFT_TAG_EPOCH_CHAIN,
    BFT_TAG_MELT_PARTIAL_SIG, BFT_TAG_PREPARE_VOTE, BFT_TAG_PROPOSAL, BFT_TAG_TX_CONFIRM_OBS,
    BFT_TAG_VIEW_CHANGE, DOMAIN_BFT_FAST_REORG, DOMAIN_BFT_MSG, DOMAIN_BFT_PRECOMMIT,
    DOMAIN_GOV_CERT, MAX_VIEW_JUMP,
};
pub use engine::{
    FederationConfig, FederationEngine, L1SyncReport, MeltBatchReport, SolvencySnapshot,
    VaultAddressSummary, VaultReserveUtxo, VaultReservesSnapshot,
    DEFAULT_LATE_DEPOSIT_MONITOR_SECS, DEFAULT_MAX_ACTIVE_UNPAID_MELT_QUOTES,
    DEFAULT_MAX_ACTIVE_UNPAID_MINT_QUOTES, DEFAULT_MAX_DEPOSIT_OBS_PER_POLL,
    DEFAULT_SUBTREE_BUCKET_HEIGHT, DEFAULT_TREE_SUNSET_SECS, MAX_DEPOSIT_SPLIT_CHUNKS,
    MIN_MAINNET_MIGRATION_GRACE_SECS, MIN_MAINNET_TREE_SUNSET_SECS,
};
pub use error::{FedError, FedResult};
pub use l1_tx::{
    build_multisig_rbf_bump, rbf_shrink_sighash, MultisigDescriptor, OutPoint, Output,
    PartialInput, PartialSig, PartialTx, RbfShrinkProof, Transaction, TxAuth, TxBump, Utxo,
    MAX_RBF_SHRINK_PROOFS, MAX_TX_IO, MIN_TX_AUTH_BYTES, XSLMS_INTEGRITY_TAG_LEN, XSLMS_PREFIX,
    XSLMS_VERSION,
};
pub use rpc_client::{
    AddressHistoryEntry, BumpTxResult, ChainInfo, DsProofEntry, HistoryInput, HistoryOutput,
    HttpScrupleL1Rpc, MempoolInfo, MempoolTxEntry, MockScrupleL1Rpc, RpcCookieSource, ScrupleL1Rpc,
    SpendableUtxo, SubmitTxResult, TxInfo,
};
pub use storage::{
    FedStorage, FedStorageProbe, IdempotencyMatchKind, MeltBatchState, PrunedTreeSnapshot,
    StoragePruneReport, StoredDepositQuote, StoredEpochHeader, StoredFederationState,
    StoredMeltBatch, StoredMeltIdempotency, StoredMeltRecord, StoredRecoveryHint,
    StoredSwapIdempotency, StoredTreeMeta, StoredVaultTransfer, VaultTransferKind,
    VaultTransferState, BFT_LOCK_TABLE, BFT_LOG_TABLE, DEFAULT_BFT_LOG_MIN_KEEP_EPOCHS,
    DEFAULT_BFT_LOG_RETENTION_SECS, DEFAULT_STORAGE_PRUNE_BATCH_LIMIT,
    DEFAULT_SWAP_IDEMPOTENCY_RETENTION_SECS, EPOCHS_INLINE_PRUNE_LIMIT, EPOCHS_TABLE,
    EPOCHS_TABLE_KEEP_TAIL, FED_DEPOSITS_TABLE, FED_META_TABLE, MELTS_TABLE,
    MELT_IDEMPOTENCY_TABLE, MERKLE_TREES_TABLE, MERKLE_TREE_META_TABLE,
    PAID_UNISSUED_DEPOSITS_TABLE, PENDING_NULLIFIERS_TABLE, RECOVERY_HINTS_TABLE,
    SPENT_NULLIFIERS_TABLE, SWAP_IDEMPOTENCY_EXPIRY_TABLE, SWAP_IDEMPOTENCY_TABLE,
    UNPAID_DEPOSIT_EXPIRY_TABLE, UNPAID_MELT_EXPIRY_TABLE, USED_GOV_CERTS_TABLE, VAULT_UTXOS_TABLE,
};
pub use vault::{
    build_single_guardian_setup, compute_melt_batch_fee, distinct_partial_input_addr_count,
    estimate_melt_batch_signed_bytes, estimate_multisig_tx_fee, exact_signed_multisig_tx_bytes,
    export_cold_to_hot_refill, generate_local_guardian_keys,
    generate_local_guardian_keys_from_seeds, min_relay_fee_for_tx_bytes, multisig_auth_entry_bytes,
    sign_cold_refill_partial_tx, transpose_pubkey_batches, ApprovedMeltPayout, ColdRefillExport,
    ConservationInputs, DerivedVaultAddress, GuardianPartialSigs, GuardianPublicBundle,
    HotSignerPolicy, IsolatedHotSigner, LocalGuardianSecretFile, MeltBatchSizeEstimator,
    SignedMeltBatch, VaultKeyManager, VaultTier, VaultUtxoRecord, COLD_VAULT_ACCOUNT,
    DEFAULT_COLD_HD_COUNT, DEFAULT_HOT_HD_COUNT, HOT_POOL_ACCOUNT, MAX_MELTS_PER_BATCH,
    MAX_OUTPUT_ENCODED_LEN,
};
