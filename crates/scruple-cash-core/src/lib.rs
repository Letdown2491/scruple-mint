//! `scruple-cash-core` — 100% pure-Rust, 100% post-quantum core primitives, Bech32m addresses,
//! depth-28 Merkle trees, SQIsign P2PK & BLAKE3 HTLC locks, `scashA...` bearer note codec,
//! deterministic BIP-39 recovery hints, and shared protocol types for SIP-0002 Scruple eCash.

pub mod address;
pub mod codec;
pub mod crypto;
pub mod error;
pub mod hd;
pub mod locks;
pub mod merkle;
pub mod params;
pub mod protocol;
pub mod serde_hex;
pub mod sqisign;
pub mod subseed;
pub mod token;

pub use address::{
    address_hash_from_pubkey, format_address, format_address_bech32m,
    format_multisig_address_bech32m, multisig_address_hash, network_address_hrp, parse_address,
    parse_address_for_network, parse_address_with_network, parse_bech32m_address,
    parse_bech32m_for_network, ScrupleAddress,
};
pub use codec::{Decoder, Encoder};
pub use crypto::{
    blake3_domain, blake3_hash, compute_commitment, compute_context_secret, compute_federation_id,
    compute_hints_hash, compute_hints_hash_with_refund, compute_htlc_sha256_digest,
    compute_melt_bind_digest, compute_melt_bind_digest_with_refund, compute_mint_claim_digest,
    compute_mint_quote_attestation_digest, compute_mint_quote_attestation_digest_for,
    compute_note_id, compute_nullifier, compute_spend_digest, compute_swap_bind_digest,
    epoch_attestation_digest, merkle_leaf_hash, merkle_node_hash,
    validate_and_compute_mint_commitments, validate_guardian_descriptors,
    verify_mint_claim_signature, Hash32, HintTag, Note, BEARER_LOCK_HASH, BIND_CONTEXT_MELT,
    BIND_CONTEXT_SWAP, DOMAIN_BIND, DOMAIN_COMMITMENT, DOMAIN_CONTEXT, DOMAIN_EPOCH_ATTEST,
    DOMAIN_FEDERATION, DOMAIN_HINT, DOMAIN_HTLC, DOMAIN_HTLC_SHA256, DOMAIN_MERKLE_LEAF,
    DOMAIN_MERKLE_NODE, DOMAIN_MINT_CLAIM, DOMAIN_MINT_CLAIM_HD, DOMAIN_MINT_QUOTE,
    DOMAIN_MINT_QUOTE_V2, DOMAIN_NOTE_ID, DOMAIN_NULLIFIER, DOMAIN_P2PK, DOMAIN_SECRET,
    DOMAIN_SEND_SECRET, DOMAIN_SPEND, DOMAIN_SUBSEED, DOMAIN_SUBSEED_TOKEN, DOMAIN_TOKEN, HASH_LEN,
    MLDSA65_BFT_CONTEXT, REFUND_HINT_SENTINEL,
};
pub use error::{CoreError, CoreResult};
pub use hd::{
    decrypt_recovery_hint, derive_hint_key, derive_hint_nonce, derive_hint_nonce_for_payload,
    derive_hint_tag, derive_mint_claim_keypair, derive_note_secret, derive_send_note_secret,
    encrypt_recovery_hint, generate_mnemonic_24, mnemonic_to_master_seed, parse_mnemonic_24,
    validate_recovery_hint_ciphertext, MonotonicCounterTracker, RecoveryHintPlaintext,
    HINT_CIPHERTEXT_LEN, HINT_LEGACY_CIPHERTEXT_LEN, HINT_NONCE_LEN, HINT_PLAINTEXT_LEN,
};
pub use locks::{
    compute_htlc_digest, verify_lock_spend, HtlcLock, HtlcSha256Lock, HtlcWitness,
    LockAuthorization, LockDescriptor, LockWitness, P2pkLock, P2pkWitness, LOCK_TAG_HTLC,
    LOCK_TAG_HTLC_SHA256, LOCK_TAG_P2PK,
};
pub use merkle::{
    empty_roots, verify_merkle_path, IncrementalMerkleTree, MerklePath, EMPTY_LEAF_HASH,
};
pub use params::{
    checked_amount_sum, is_supported_addr_version, min_bft_threshold, validate_bft_quorum_numbers,
    validate_federation_quorum, validate_non_negative_amount, validate_note_amount, Network,
    NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1, BASE_UNIT,
    DEFAULT_RESTORE_GAP_LIMIT, DEVNET_P2P_MAGIC, DUST_FLOOR, GRAINS_PER_SCRUPLE,
    MAX_CHECKSTATE_BATCH, MAX_L1_TX_SIZE, MAX_MULTISIG_KEYS, MAX_NOTE_AMOUNT_EXCLUSIVE,
    MAX_RESTORE_BATCH, MAX_STANDARD_TX_OUTPUTS, MAX_STARK_PROOF_BYTES, MAX_SWAP_INPUTS,
    MAX_SWAP_OUTPUTS, MAX_TREE_LEAVES, MIN_NOTE_AMOUNT, MIN_RELAY_FEE_PER_BYTE, MIN_SWAP_INPUTS,
    NAME, P2P_MAGIC, ROLLING_ROOT_WINDOW, SUITE_PQ_LATTICE_BLINDSIG, SUITE_PQ_STARK_BLAKE3,
    SUITE_PQ_STARK_POSEIDON2, SYMBOL, TESTNET_P2P_MAGIC, TICKER, TREE_DEPTH,
    TREE_ROTATION_THRESHOLD_LEAVES,
};
pub use protocol::{
    effective_supported_lock_tags, CheckStateRequest, CheckStateResponse, CustodyConfig,
    CustodyMode, FederationInfo, FederationStatus, FeePolicy, GuardianDescriptor,
    GuardianSignature, L1Policy, MeltQuote, MeltQuoteRequest, MeltRequest, MeltResponse, MeltSpeed,
    MeltState, MerklePathResponse, MerkleRootResponse, MerkleSubtreeResponse, MintLimits,
    MintOutputSpec, MintQuote, MintQuoteRequest, MintQuoteState, MintRequest, MintResponse,
    NullifierState, RecoveryHint, RecoveryHintEnvelope, RestoreHintEntry, RestoreRequest,
    RestoreResponse, RetiredTreeInfo, SwapRequest, SwapResponse, TreeState, TreesInfo,
};
pub use sqisign::{
    check_signature_hints_fast, derive_child_seed, derive_multisig_child_seed,
    derive_multisig_keypair, derive_multisig_pubkey, generate_keypair, generate_keypair_from_seed,
    sign_message, validate_public_key_curve, verify_signature, PK_LEN, SIG_LEN,
};
pub use subseed::{
    decode_sub_seed_token, derive_sub_seed, encode_sub_seed_token, SubSeedV1, SUBSEED_LEN,
    SUBSEED_TOKEN_LEN, SUBSEED_TOKEN_PREFIX, SUBSEED_TOKEN_VERSION_V1,
};
pub use token::{
    compute_token_checksum, CompactNote, TokenV1, MAX_LOCK_DESC_LEN, MAX_MEMO_LEN, MAX_TOKEN_NOTES,
    MAX_URL_LEN, NOTE_FLAG_HAS_LOCK_DESCRIPTOR, TOKEN_CHECKSUM_LEN, TOKEN_PREFIX, TOKEN_VERSION_V1,
};
