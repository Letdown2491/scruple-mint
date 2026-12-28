//! Full multi-federation SIP-0002 wallet SDK: BIP-39 init & privacy-preserving restore,
//! `$M$-of-$N$` ML-DSA-65 attestation verification, 1,024-leaf subtree caching, write-ahead
//! crash-safe STARK `/v1/swap` & `/v1/melt/xsl`, mandatory swap-on-receipt, cross-tree
//! migration, and post-quantum BLAKE3 + SQIsign HTLCs.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use scruple_cash_core::serde_hex::hex32;
use scruple_cash_core::{
    compute_commitment, compute_htlc_digest, compute_htlc_sha256_digest,
    compute_melt_bind_digest_with_refund, compute_mint_claim_digest, compute_note_id,
    compute_nullifier, compute_spend_digest, compute_swap_bind_digest, decode_sub_seed_token,
    decrypt_recovery_hint, derive_mint_claim_keypair, derive_multisig_keypair, derive_note_secret,
    derive_send_note_secret, derive_sub_seed, encode_sub_seed_token, encrypt_recovery_hint,
    generate_mnemonic_24, mnemonic_to_master_seed, parse_bech32m_for_network, parse_mnemonic_24,
    sign_message, verify_merkle_path, CheckStateRequest, CompactNote, CoreError, CustodyMode,
    FederationInfo, Hash32, HintTag, HtlcLock, HtlcSha256Lock, HtlcWitness, LockAuthorization,
    LockDescriptor, LockWitness, MeltQuote, MeltQuoteRequest, MeltRequest, MeltResponse, MeltSpeed,
    MeltState, MerklePath, MerkleRootResponse, MerkleSubtreeResponse, MintOutputSpec, MintQuote,
    MintQuoteRequest, MintQuoteState, MintRequest, MintResponse, MonotonicCounterTracker, Network,
    NullifierState, P2pkWitness, RecoveryHintEnvelope, RestoreHintEntry, RestoreRequest,
    SwapRequest, SwapResponse, TokenV1, TreeState, ADDR_VERSION_MULTISIG_SQISIGN_L1,
    BEARER_LOCK_HASH, DEFAULT_RESTORE_GAP_LIMIT, DUST_FLOOR, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256,
    MAX_CHECKSTATE_BATCH, MAX_MEMO_LEN, MAX_RESTORE_BATCH, MAX_SWAP_INPUTS, MAX_URL_LEN, PK_LEN,
    SIG_LEN, SUITE_PQ_STARK_BLAKE3, TOKEN_VERSION_V1,
};
use scruple_cash_zk::{
    prove_swap_melt, InputNoteWitness, OutputNoteWitness, SwapMeltPublicInputs, SwapMeltWitness,
};

use crate::attest::{
    extract_verified_subtree_path, verify_federation_info, verify_merkle_root_checked,
    verify_merkle_root_response, verify_mint_quote_sigs, verify_mint_response_and_root,
    verify_subtree_attestation_against_verified_root, verify_swap_response,
    verify_swap_response_and_root, VerifiedMerkleRoot,
};
use crate::client::{build_http_client, build_privacy_http_client, FederationClient};
use crate::error::{WalletError, WalletResult};
use crate::prepared::{
    PreparedFederationSnapshot, PreparedReceiveBundle, PreparedReceiveReceipt,
    PreparedReceiveSecret, MAX_PREPARED_RECEIVE_SECRETS,
};
use crate::storage::{
    CompletedReceiveRecord, FederationRecord, HtlcSecretRecord, IssuedMintQuoteRef,
    PendingMeltRecord, PendingMintQuoteRecord, PendingOutputNote, PendingReceiveMode,
    PendingReceiveRecord, PendingSendRecord, ProvisionedSubSeedRecord, SentTokenRecord,
    SentTokenState, SubSeedSlotStatus, WalletData, WalletNote, WalletNoteState, WalletStore,
    DEFAULT_SOFT_BALANCE_CAP_GRAINS,
};

/// 1,024-leaf privacy subtree bucket height (`2^10 = 1,024`) per SIP-0002 §6.1 / §8.5.
pub const SUBTREE_BUCKET_HEIGHT: u8 = 10;
pub const SUBTREE_BUCKET_SIZE: u32 = 1u32 << SUBTREE_BUCKET_HEIGHT;

/// Bounded retry attempts when concurrent appends advance `anchor_root` between `merkle_root`
/// and `merkle_subtree` HTTP fetches.
const SUBTREE_SYNC_MAX_ATTEMPTS: usize = 4;

/// Normative privacy padding multiples per SIP-0002 §8.5.
pub const CHECKSTATE_PADDING_MULTIPLE: usize = 32;
pub const RESTORE_PADDING_MULTIPLE: usize = 64;

/// Deterministic SQIsign HD account for user P2PK / HTLC lock keys (distinct from Cold=0 / Hot=1).
pub const USER_LOCK_SQISIGN_ACCOUNT: u32 = 2;

/// Hard client-side safety ceiling on `swap_fee_grains` (0.001 XSL = 100,000 grains) to reject
/// absurd fee-burn spikes even on single-host endpoints (H6).
pub const MAX_REASONABLE_SWAP_FEE_GRAINS: u64 = 100_000;

/// Default forward/backward scan radius around `mint_claim_counters` when resolving a quote's
/// SQIsign `claim_pubkey` without a cached `claim_key_index` (e.g. after BIP-39 restore).
pub const DEFAULT_MINT_CLAIM_SCAN_RADIUS: u32 = 64;

/// Hard upper bound on fallback SQIsign key derivations during a single `resolve_mint_claim_secret`
/// call so foreign quote IDs cannot trigger unbounded CPU work.
pub const MAX_MINT_CLAIM_SCAN_BUDGET: u32 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReceiveMode {
    Plain,
    HtlcClaim(Hash32),
    Refund,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HtlcHashKind {
    Blake3,
    Sha256,
}

impl HtlcHashKind {
    fn compute_digest(self, preimage: &Hash32) -> Hash32 {
        match self {
            Self::Blake3 => compute_htlc_digest(preimage),
            Self::Sha256 => compute_htlc_sha256_digest(preimage),
        }
    }

    fn wrap_witness(self, witness: HtlcWitness) -> LockWitness {
        match self {
            Self::Blake3 => LockWitness::Htlc(witness),
            Self::Sha256 => LockWitness::HtlcSha256(witness),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct HtlcLockView {
    kind: HtlcHashKind,
    htlc_digest: Hash32,
    receiver_pk: [u8; PK_LEN],
    locktime: u64,
    refund_pk: [u8; PK_LEN],
}

fn extract_htlc_lock(desc: &LockDescriptor) -> Option<HtlcLockView> {
    match desc {
        LockDescriptor::Htlc(h) => Some(HtlcLockView {
            kind: HtlcHashKind::Blake3,
            htlc_digest: h.htlc_digest,
            receiver_pk: h.receiver_pk,
            locktime: h.locktime,
            refund_pk: h.refund_pk,
        }),
        LockDescriptor::HtlcSha256(h) => Some(HtlcLockView {
            kind: HtlcHashKind::Sha256,
            htlc_digest: h.htlc_digest,
            receiver_pk: h.receiver_pk,
            locktime: h.locktime,
            refund_pk: h.refund_pk,
        }),
        LockDescriptor::P2pk(_) => None,
    }
}

fn build_htlc_witness(
    htlc: &HtlcLockView,
    sig: [u8; SIG_LEN],
    refund_path: bool,
    htlc_preimage: Option<Hash32>,
) -> WalletResult<LockWitness> {
    let inner = if refund_path {
        HtlcWitness::Refund { sig }
    } else {
        let preimage = htlc_preimage.ok_or_else(|| {
            WalletError::Htlc(
                "HTLC claim requires explicit 32-byte preimage via htlc_claim()".into(),
            )
        })?;
        if htlc.kind.compute_digest(&preimage) != htlc.htlc_digest {
            return Err(WalletError::Htlc(
                "supplied preimage does not match HTLC digest".into(),
            ));
        }
        HtlcWitness::Claim { preimage, sig }
    };
    Ok(htlc.kind.wrap_witness(inner))
}

fn build_lock_witness(
    desc: &LockDescriptor,
    sig: [u8; SIG_LEN],
    refund_path: bool,
    htlc_preimage: Option<Hash32>,
) -> WalletResult<LockWitness> {
    match desc {
        LockDescriptor::P2pk(_) => Ok(if refund_path {
            LockWitness::P2pk(P2pkWitness::Refund { sig })
        } else {
            LockWitness::P2pk(P2pkWitness::Receiver { sig })
        }),
        LockDescriptor::Htlc(_) | LockDescriptor::HtlcSha256(_) => {
            let htlc = extract_htlc_lock(desc).expect("HTLC variant");
            build_htlc_witness(&htlc, sig, refund_path, htlc_preimage)
        }
    }
}

/// Summary of wallet balances across all joined federations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederationBalance {
    pub federation_id: String,
    pub network: Network,
    pub unspent_grains: u64,
    pub pending_send_grains: u64,
    #[serde(default)]
    pub unclaimed_sent_grains: u64,
    pub pending_melt_grains: u64,
    pub soft_balance_cap_grains: u64,
    pub unspent_note_count: usize,
    pub retired_tree_note_count: usize,
    pub retired_tree_grains: u64,
    pub guardian_urls: Vec<String>,
}

/// Result of a `Wallet::send` operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendResult {
    /// Persisted `SentTokenRecord::id` in `WalletData::sent_tokens` (equals `swap.request_id`).
    #[serde(default)]
    pub sent_id: String,
    pub token: String,
    pub amount_grains: u64,
    pub fee_grains: u64,
    pub change_grains: u64,
    pub swap: SwapResponse,
}

/// Result of a `Wallet::melt` submission.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeltSubmission {
    pub quote: MeltQuote,
    pub response: MeltResponse,
    /// Total eCash grains burned (`quote.amount_grains + quote.fee_reserve_grains`).
    pub melt_amount_grains: u64,
    /// Fee reserve included in `melt_amount_grains` (`min_melt_fee_reserve_grains` for Batched,
    /// `2x` for Immediate).
    pub fee_reserve_grains: u64,
    pub change_grains: u64,
}

/// Summary returned by `Wallet::recover_pending`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecoverySummary {
    pub recovered_sends: Vec<SendResult>,
    pub recovered_mints: Vec<String>,
    pub recovered_receives: Vec<String>,
    pub recovered_melts: Vec<String>,
    pub errors: Vec<String>,
}

/// Result of a `Wallet::restore_from_mnemonic` scan across a federation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreSummary {
    pub federation_id: String,
    pub trees_scanned: Vec<u32>,
    pub total_hints_found: usize,
    pub unspent_notes_restored: usize,
    pub restored_balance_grains: u64,
    #[serde(default)]
    pub unclaimed_sent_tokens_restored: usize,
    #[serde(default)]
    pub unclaimed_sent_grains: u64,
    pub next_counters: BTreeMap<u32, u32>,
}

/// Post-quantum BLAKE3 + SQIsign HTLC invoice generated by a receiver (Bob).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtlcInvoice {
    pub amount_grains: u64,
    pub htlc_digest_hex: String,
    pub receiver_pk_hex: String,
}

/// Result of querying a federation via privacy-padded `/v1/checkstate` for an HTLC note's
/// claim status and (if claimed) its cryptographically verified 32-byte preimage (SIP-0002 §6.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HtlcPreimageStatus {
    /// The HTLC note is still unspent (`UNSPENT`).
    Unspent,
    /// The HTLC note's nullifier is locked in a pending melt (`PENDING`).
    Pending,
    /// The HTLC note was claimed and the returned 32-byte preimage was locally verified against
    /// the token's lock descriptor digest (`0x02` BLAKE3 or `0x03` SHA-256).
    Claimed {
        #[serde(with = "hex32")]
        preimage: Hash32,
    },
    /// The HTLC note is `SPENT`, but no matching claim preimage was disclosed (e.g., it was
    /// reclaimed via the expired `Refund` path, or claimed on an older mint that does not serve
    /// HTLC preimages).
    SpentWithoutPreimage,
    /// The HTLC note's Merkle tree was sunset-pruned (`PRUNED`).
    Pruned,
}

pub(crate) struct InputNoteSpec {
    pub(crate) leaf_index: u32,
    pub(crate) amount: u64,
    pub(crate) secret: Hash32,
    pub(crate) lock_hash: Hash32,
}

pub(crate) struct DerivedHdOutput {
    pub(crate) secret: Zeroizing<Hash32>,
    pub(crate) note_id: Hash32,
    pub(crate) commitment: Hash32,
    pub(crate) recovery_hint: RecoveryHintEnvelope,
}

struct RestoredHintCandidate {
    counter: u32,
    secret: Hash32,
    leaf_index: u32,
    amount: u64,
    lock_hash: Hash32,
    nullifier: Hash32,
}

/// High-level multi-federation SIP-0002 post-quantum eCash wallet.
pub struct Wallet {
    store: WalletStore,
    data: WalletData,
    /// Active 64-byte root seed: BIP-39 `master_seed_64` on primary wallets, or SIP-0003
    /// `sub_seed_64` on isolated sub-seed wallets.
    master_seed: Zeroizing<[u8; 64]>,
    sqisign_keypair_cache: OnceLock<([u8; PK_LEN], Zeroizing<Vec<u8>>)>,
    http_client: OnceLock<reqwest::Client>,
    privacy_http_client: OnceLock<reqwest::Client>,
}

impl Wallet {
    /// Initialize a brand-new wallet with a fresh 24-word BIP-39 mnemonic on disk.
    pub fn init(
        wallet_dir: impl AsRef<Path>,
        network: Network,
        passphrase: Option<String>,
        default_soft_cap_grains: Option<u64>,
    ) -> WalletResult<(Self, String)> {
        let store = WalletStore::new(wallet_dir, passphrase);
        ensure_no_wallet(&store)?;
        let mnemonic = generate_mnemonic_24()?;
        let phrase = mnemonic.to_string();
        let master_seed = mnemonic_to_master_seed(&mnemonic, "");
        let cap = default_soft_cap_grains.unwrap_or(DEFAULT_SOFT_BALANCE_CAP_GRAINS);
        let data = WalletData::new(network, phrase.clone(), cap);
        store.save(&data)?;
        Ok((
            Self {
                store,
                data,
                master_seed,
                sqisign_keypair_cache: OnceLock::new(),
                http_client: OnceLock::new(),
                privacy_http_client: OnceLock::new(),
            },
            phrase,
        ))
    }

    /// Initialize a new wallet from an existing 24-word BIP-39 mnemonic (before scanning federations).
    /// Fails if `wallet_dir` already has a wallet, even one with the same words, because replacing it
    /// would lose its pending operations.
    pub fn from_mnemonic(
        wallet_dir: impl AsRef<Path>,
        network: Network,
        mnemonic_phrase: &str,
        passphrase: Option<String>,
        default_soft_cap_grains: Option<u64>,
    ) -> WalletResult<Self> {
        let mnemonic = parse_mnemonic_24(mnemonic_phrase)?;
        let normalized = mnemonic.to_string();
        // Check before deriving the seed, so a refused import never computes it.
        let store = WalletStore::new(wallet_dir, passphrase);
        ensure_no_wallet(&store)?;
        let master_seed = mnemonic_to_master_seed(&mnemonic, "");
        let cap = default_soft_cap_grains.unwrap_or(DEFAULT_SOFT_BALANCE_CAP_GRAINS);
        let mut data = WalletData::new(network, normalized, cap);
        // Existing words may already have live SIP-0003 sub-wallets on other devices whose slot
        // metadata is not on-chain; require explicit confirmation of the starting slot index
        // before `provision_next_sub_seed()` allocates sequential slots.
        data.subseed_allocation_confirmed = false;
        store.save(&data)?;
        Ok(Self {
            store,
            data,
            master_seed,
            sqisign_keypair_cache: OnceLock::new(),
            http_client: OnceLock::new(),
            privacy_http_client: OnceLock::new(),
        })
    }

    /// Initialize a new isolated wallet from a SIP-0003 `xslsubA...` sub-seed envelope.
    ///
    /// Strictly validates the `xslsubA...` envelope per SIP-0003 §3.4 (rejecting raw mnemonics,
    /// raw hex, whitespace, index `0`, all-zero seeds, or invalid checksums). Fails if `wallet_dir`
    /// already has a wallet. Never stores a master mnemonic on disk.
    pub fn from_sub_seed(
        wallet_dir: impl AsRef<Path>,
        network: Network,
        sub_seed_token: &str,
        passphrase: Option<String>,
        default_soft_cap_grains: Option<u64>,
    ) -> WalletResult<Self> {
        let decoded = decode_sub_seed_token(sub_seed_token)?;
        let store = WalletStore::new(wallet_dir, passphrase);
        ensure_no_wallet(&store)?;
        let cap = default_soft_cap_grains.unwrap_or(DEFAULT_SOFT_BALANCE_CAP_GRAINS);
        let data = WalletData::new_sub_seed(network, decoded.subseed_index, decoded.sub_seed, cap);
        store.save(&data)?;
        Ok(Self {
            store,
            data,
            master_seed: Zeroizing::new(decoded.sub_seed),
            sqisign_keypair_cache: OnceLock::new(),
            http_client: OnceLock::new(),
            privacy_http_client: OnceLock::new(),
        })
    }

    /// Open an existing persisted wallet (primary mnemonic or SIP-0003 sub-seed) and enforce
    /// active `--network` match.
    pub fn open(
        wallet_dir: impl AsRef<Path>,
        expected_network: Network,
        passphrase: Option<String>,
    ) -> WalletResult<Self> {
        let store = WalletStore::new(wallet_dir, passphrase);
        let data = store.load()?;
        if data.network != expected_network {
            return Err(WalletError::NetworkMismatch {
                expected: expected_network.to_string(),
                actual: data.network.to_string(),
            });
        }
        let master_seed = data.resolve_root_seed()?;
        Ok(Self {
            store,
            data,
            master_seed,
            sqisign_keypair_cache: OnceLock::new(),
            http_client: OnceLock::new(),
            privacy_http_client: OnceLock::new(),
        })
    }

    /// Restore a wallet from a 24-word BIP-39 mnemonic across one or more federation URLs using
    /// normative padded/shuffled `/v1/restore` (multiples of 64) and `/v1/checkstate` (multiples
    /// of 32) privacy batches split across guardians, preserving monotonic HD counters
    /// (`max_discovered_counter + 1 + 16`) per SIP-0002 §3.6 & §8.5.
    pub async fn restore_from_mnemonic(
        wallet_dir: impl AsRef<Path>,
        network: Network,
        mnemonic_phrase: &str,
        passphrase: Option<String>,
        federation_urls: &[String],
        gap_limit: Option<u32>,
    ) -> WalletResult<(Self, Vec<RestoreSummary>)> {
        let store = WalletStore::new(&wallet_dir, passphrase.clone());
        let mut wallet = if store.exists() {
            let existing = Self::open(&wallet_dir, network, passphrase)?;
            if existing.is_sub_seed() {
                return Err(WalletError::InvalidArgument(
                    "existing wallet-dir is a sub-seed wallet, not a primary mnemonic wallet"
                        .into(),
                ));
            }
            let parsed = parse_mnemonic_24(mnemonic_phrase)?;
            if existing.data.mnemonic != parsed.to_string() {
                return Err(WalletError::InvalidArgument(
                    "existing wallet-dir has a different mnemonic".into(),
                ));
            }
            existing
        } else {
            Self::from_mnemonic(&wallet_dir, network, mnemonic_phrase, passphrase, None)?
        };

        let gap = gap_limit.unwrap_or(DEFAULT_RESTORE_GAP_LIMIT).max(1);
        let mut summaries = Vec::new();
        for url in federation_urls {
            let info = wallet
                .join_federation(std::slice::from_ref(url), None)
                .await?;
            let summary = wallet.restore_federation(&info.federation_id, gap).await?;
            summaries.push(summary);
        }
        Ok((wallet, summaries))
    }

    /// Restore an isolated SIP-0003 sub-seed wallet from an `xslsubA...` envelope across one or
    /// more federation URLs using standard two-pass privacy-padded `/v1/restore` + `/v1/checkstate`.
    pub async fn restore_from_sub_seed(
        wallet_dir: impl AsRef<Path>,
        network: Network,
        sub_seed_token: &str,
        passphrase: Option<String>,
        federation_urls: &[String],
        gap_limit: Option<u32>,
    ) -> WalletResult<(Self, Vec<RestoreSummary>)> {
        let decoded = decode_sub_seed_token(sub_seed_token)?;
        let store = WalletStore::new(&wallet_dir, passphrase.clone());
        let mut wallet = if store.exists() {
            let existing = Self::open(&wallet_dir, network, passphrase)?;
            if !existing.is_sub_seed()
                || existing.subseed_index() != Some(decoded.subseed_index)
                || *existing.master_seed != decoded.sub_seed
            {
                return Err(WalletError::InvalidArgument(
                    "existing wallet-dir has a different sub-seed".into(),
                ));
            }
            existing
        } else {
            Self::from_sub_seed(&wallet_dir, network, sub_seed_token, passphrase, None)?
        };

        let gap = gap_limit.unwrap_or(DEFAULT_RESTORE_GAP_LIMIT).max(1);
        let mut summaries = Vec::new();
        for url in federation_urls {
            let info = wallet
                .join_federation(std::slice::from_ref(url), None)
                .await?;
            let summary = wallet.restore_federation(&info.federation_id, gap).await?;
            summaries.push(summary);
        }
        Ok((wallet, summaries))
    }

    /// Targeted SIP-0003 §3.5 recovery of child slot `subseed_index` (`>= 1`) directly from a
    /// master 24-word BIP-39 mnemonic. Persists ONLY the derived `sub_seed_64` and `subseed_index`
    /// in `wallet_dir` — NEVER persists the master 24-word mnemonic.
    pub async fn restore_sub_seed_from_mnemonic(
        wallet_dir: impl AsRef<Path>,
        network: Network,
        mnemonic_phrase: &str,
        subseed_index: u32,
        passphrase: Option<String>,
        federation_urls: &[String],
        gap_limit: Option<u32>,
    ) -> WalletResult<(Self, Vec<RestoreSummary>)> {
        let mnemonic = parse_mnemonic_24(mnemonic_phrase)?;
        let master_seed = mnemonic_to_master_seed(&mnemonic, "");
        let sub_seed = derive_sub_seed(&master_seed, subseed_index)?;
        let token = encode_sub_seed_token(subseed_index, &sub_seed)?;
        drop(master_seed);
        drop(sub_seed);
        Self::restore_from_sub_seed(
            wallet_dir,
            network,
            token.as_str(),
            passphrase,
            federation_urls,
            gap_limit,
        )
        .await
    }

    pub fn network(&self) -> Network {
        self.data.network
    }

    /// Return `true` if this wallet is backed by a SIP-0003 sub-seed instead of a 24-word mnemonic.
    pub fn is_sub_seed(&self) -> bool {
        self.data.is_sub_seed()
    }

    /// Return the SIP-0003 child slot index (`>= 1`) for sub-seed wallets, or `None` for primary
    /// mnemonic wallets.
    pub fn subseed_index(&self) -> Option<u32> {
        self.data.subseed_index
    }

    /// Return the 24-word BIP-39 mnemonic for primary wallets, or `""` for SIP-0003 sub-seed
    /// wallets (prefer [`Self::mnemonic_opt`] when handling both wallet types).
    pub fn mnemonic(&self) -> &str {
        &self.data.mnemonic
    }

    /// Return `Some(mnemonic)` for primary 24-word BIP-39 wallets, or `None` for SIP-0003 sub-seed
    /// wallets (which never persist a master mnemonic).
    pub fn mnemonic_opt(&self) -> Option<&str> {
        if self.is_sub_seed() || self.data.mnemonic.is_empty() {
            None
        } else {
            Some(&self.data.mnemonic)
        }
    }

    fn derive_sub_seed_token_raw(&self, subseed_index: u32) -> WalletResult<Zeroizing<String>> {
        let sub_seed = derive_sub_seed(&self.master_seed, subseed_index)?;
        Ok(encode_sub_seed_token(subseed_index, &sub_seed)?)
    }

    /// Return `true` if this primary wallet has confirmed its starting SIP-0003 slot index for
    /// sequential provisioning ([`Self::provision_next_sub_seed`]).
    ///
    /// Returns `true` for newly generated primary wallets (`Wallet::init`) and legacy pre-SIP-0003
    /// wallet files, `false` for primary wallets created from an existing mnemonic
    /// (`Wallet::from_mnemonic` / `Wallet::restore_from_mnemonic`) until
    /// [`Self::confirm_next_subseed_index`] is called, and `false` for sub-seed wallets.
    pub fn is_subseed_allocation_confirmed(&self) -> bool {
        !self.is_sub_seed() && self.data.subseed_allocation_confirmed
    }

    /// Confirm the starting SIP-0003 child slot index (`>= 1`) for sequential provisioning on a
    /// primary wallet, advancing `next_subseed_index` monotonically to at least `min_next_index`,
    /// marking slot allocation confirmed, and persisting state to disk.
    ///
    /// Refuses `min_next_index == 0` and refuses on sub-seed wallets.
    pub fn confirm_next_subseed_index(&mut self, min_next_index: u32) -> WalletResult<u32> {
        if self.is_sub_seed() {
            return Err(WalletError::InvalidArgument(
                "sub-seed wallets do not allocate child sub-seed slots".into(),
            ));
        }
        if min_next_index == 0 {
            return Err(WalletError::Core(CoreError::InvalidSubSeedIndex(0)));
        }
        let effective_next = self.data.next_subseed_index.max(1).max(min_next_index);
        self.data.next_subseed_index = effective_next;
        self.data.subseed_allocation_confirmed = true;
        self.save()?;
        Ok(effective_next)
    }

    /// Deterministically derive a SIP-0003 `xslsubA...` provisioning envelope for child slot
    /// `subseed_index` (`>= 1`), persisting `ACTIVE` slot metadata and advancing
    /// `next_subseed_index` past `subseed_index` so sequential provisioning never hands out the
    /// same slot a second time.
    ///
    /// Re-exporting an already-`ACTIVE` slot is allowed (preserving its existing label and
    /// `next_subseed_index`). Strictly refuses `subseed_index == 0`, refuses `RETIRED` or
    /// `COMPROMISED` slots (SIP-0003 §3.5; use [`Self::restore_sub_seed_from_mnemonic`] to sweep
    /// funds from a compromised slot), and refuses if `self` is already a sub-seed wallet
    /// (SIP-0003 §3.2 flat hierarchy).
    pub fn derive_sub_seed_token(&mut self, subseed_index: u32) -> WalletResult<Zeroizing<String>> {
        if self.is_sub_seed() {
            return Err(WalletError::InvalidArgument(
                "sub-seed wallets cannot derive nested sub-seeds; provision slots only from the primary mnemonic wallet (SIP-0003)"
                    .into(),
            ));
        }
        if subseed_index == 0 {
            return Err(WalletError::Core(CoreError::InvalidSubSeedIndex(0)));
        }
        if let Some(existing) = self.data.provisioned_subseeds.get(&subseed_index) {
            if existing.status != SubSeedSlotStatus::Active {
                return Err(WalletError::InvalidArgument(format!(
                    "cannot derive sub-seed token for slot {subseed_index}: slot is marked {:?} \
                     (SIP-0003 §3.5 forbids reactivating or reassigning retired/compromised slots; \
                     use restore_sub_seed_from_mnemonic to sweep funds)",
                    existing.status
                )));
            }
        }
        let token = self.derive_sub_seed_token_raw(subseed_index)?;
        let mut dirty = false;
        if let std::collections::btree_map::Entry::Vacant(entry) =
            self.data.provisioned_subseeds.entry(subseed_index)
        {
            entry.insert(ProvisionedSubSeedRecord {
                subseed_index,
                label: String::new(),
                created_unix: current_unix_secs(0),
                status: SubSeedSlotStatus::Active,
            });
            dirty = true;
        }
        let min_next = subseed_index.saturating_add(1);
        if self.data.next_subseed_index < min_next {
            self.data.next_subseed_index = min_next;
            dirty = true;
        }
        if dirty {
            self.save()?;
        }
        Ok(token)
    }

    /// Allocate the next sequential SIP-0003 child slot (`1, 2, 3, ...`) on a primary wallet,
    /// persist non-secret slot metadata (`ACTIVE`, optional `label`, creation timestamp), and
    /// return `(subseed_index, xslsubA_token)`.
    ///
    /// Refuses if `self` is already a sub-seed wallet, or if this primary wallet was imported or
    /// restored from an existing 24-word mnemonic and [`Self::confirm_next_subseed_index`] has
    /// not yet been called.
    pub fn provision_next_sub_seed(
        &mut self,
        label: Option<String>,
    ) -> WalletResult<(u32, Zeroizing<String>)> {
        if self.is_sub_seed() {
            return Err(WalletError::InvalidArgument(
                "sub-seed wallets cannot provision nested sub-seeds; provision slots only from the primary mnemonic wallet (SIP-0003)"
                    .into(),
            ));
        }
        if !self.data.subseed_allocation_confirmed {
            return Err(WalletError::InvalidArgument(
                "sub-seed slot allocation is not yet confirmed on this restored/imported primary wallet: \
                 other devices may still hold active sub-seed slots; call confirm_next_subseed_index(min_next_index) \
                 (or `scruple-cash confirm-subseed-index --next-index <N>`) to confirm the starting slot index before provisioning"
                    .into(),
            ));
        }
        let mut idx = self.data.next_subseed_index.max(1);
        while self.data.provisioned_subseeds.contains_key(&idx) {
            idx = idx.checked_add(1).ok_or(CoreError::CounterExhausted)?;
        }
        let token = self.derive_sub_seed_token_raw(idx)?;
        let record = ProvisionedSubSeedRecord {
            subseed_index: idx,
            label: label.unwrap_or_default(),
            created_unix: current_unix_secs(0),
            status: SubSeedSlotStatus::Active,
        };
        self.data.provisioned_subseeds.insert(idx, record);
        self.data.next_subseed_index = idx.saturating_add(1);
        self.save()?;
        Ok((idx, token))
    }

    /// Record or update the status (`ACTIVE`, `RETIRED`, `COMPROMISED`) and optional label of a
    /// SIP-0003 child slot on a primary wallet (SIP-0003 §3.5). Advances `next_subseed_index` past
    /// `subseed_index` so retired or compromised slots are never auto-reassigned.
    ///
    /// Status transitions are strictly monotonic:
    /// - `ACTIVE -> ACTIVE | RETIRED | COMPROMISED`
    /// - `RETIRED -> RETIRED | COMPROMISED`
    /// - `COMPROMISED -> COMPROMISED`
    ///
    /// Attempting to reactivate a `RETIRED` or `COMPROMISED` slot, or downgrade `COMPROMISED` to
    /// `RETIRED`, is rejected with `WalletError::InvalidArgument`.
    pub fn set_sub_seed_status(
        &mut self,
        subseed_index: u32,
        status: SubSeedSlotStatus,
        label: Option<String>,
    ) -> WalletResult<ProvisionedSubSeedRecord> {
        if self.is_sub_seed() {
            return Err(WalletError::InvalidArgument(
                "sub-seed wallets do not manage child sub-seed slots".into(),
            ));
        }
        if subseed_index == 0 {
            return Err(WalletError::Core(CoreError::InvalidSubSeedIndex(0)));
        }
        if let Some(existing) = self.data.provisioned_subseeds.get(&subseed_index) {
            if !existing.status.can_transition_to(status) {
                return Err(WalletError::InvalidArgument(format!(
                    "cannot transition sub-seed slot {subseed_index} from {:?} to {:?} \
                     (SIP-0003 §3.5: retired slots cannot be reactivated and compromised status is permanent)",
                    existing.status, status
                )));
            }
        }
        let now = current_unix_secs(0);
        let rec = self
            .data
            .provisioned_subseeds
            .entry(subseed_index)
            .and_modify(|existing| {
                existing.status = status;
                if let Some(ref lbl) = label {
                    existing.label = lbl.clone();
                }
            })
            .or_insert_with(|| ProvisionedSubSeedRecord {
                subseed_index,
                label: label.unwrap_or_default(),
                created_unix: now,
                status,
            })
            .clone();
        let min_next = subseed_index.saturating_add(1);
        if self.data.next_subseed_index < min_next {
            self.data.next_subseed_index = min_next;
        }
        self.save()?;
        Ok(rec)
    }

    /// Return non-secret metadata for all SIP-0003 child slots provisioned from this primary wallet,
    /// sorted ascending by `subseed_index`.
    pub fn provisioned_subseeds(&self) -> Vec<ProvisionedSubSeedRecord> {
        self.data.provisioned_subseeds.values().cloned().collect()
    }

    /// Return the next sequential SIP-0003 slot index that [`Self::provision_next_sub_seed`] will
    /// allocate on a primary wallet (`>= 1`).
    pub fn next_subseed_index(&self) -> u32 {
        self.data.next_subseed_index.max(1)
    }

    pub fn data(&self) -> &WalletData {
        &self.data
    }

    /// Mutable access to underlying `WalletData` (primarily for advanced tooling / crash tests).
    pub fn data_mut(&mut self) -> &mut WalletData {
        &mut self.data
    }

    fn sqisign_keypair_ref(&self) -> &([u8; PK_LEN], Zeroizing<Vec<u8>>) {
        self.sqisign_keypair_cache.get_or_init(|| {
            derive_multisig_keypair(&self.master_seed, USER_LOCK_SQISIGN_ACCOUNT, 0)
        })
    }

    /// Return this wallet's deterministic 83-byte SQIsign Level 1 keypair for P2PK/HTLC locks.
    pub fn sqisign_keypair(&self) -> ([u8; PK_LEN], Zeroizing<Vec<u8>>) {
        let (pk, sk) = self.sqisign_keypair_ref();
        (*pk, sk.clone())
    }

    pub fn sqisign_pubkey(&self) -> [u8; PK_LEN] {
        self.sqisign_keypair_ref().0
    }

    /// Save current wallet state atomically (`fsync`ed) to disk.
    pub fn save(&self) -> WalletResult<()> {
        self.store.save(&self.data)
    }

    fn federation_rec(&self, fed_id: &Hash32) -> WalletResult<&FederationRecord> {
        let key = hex::encode(fed_id);
        self.data
            .federations
            .get(&key)
            .ok_or(WalletError::UnknownFederation(key))
    }

    fn federation_rec_mut(&mut self, fed_id: &Hash32) -> WalletResult<&mut FederationRecord> {
        let key = hex::encode(fed_id);
        self.data
            .federations
            .get_mut(&key)
            .ok_or(WalletError::UnknownFederation(key))
    }

    fn federation_info(&self, fed_id: &Hash32) -> WalletResult<FederationInfo> {
        Ok(self.federation_rec(fed_id)?.info.clone())
    }

    fn federation_threshold(&self, fed_id: &Hash32) -> WalletResult<usize> {
        Ok(self.federation_rec(fed_id)?.info.custody.threshold as usize)
    }

    /// Update the configurable per-federation soft balance cap (pocket-change discipline).
    pub fn set_soft_balance_cap(&mut self, fed_id: &Hash32, cap_grains: u64) -> WalletResult<()> {
        self.federation_rec_mut(fed_id)?.soft_balance_cap_grains = cap_grains;
        self.save()
    }

    /// Return current unspent, pending, and retired-tree balances across all joined federations.
    pub fn balances(&self) -> Vec<FederationBalance> {
        self.data
            .federations
            .iter()
            .map(|(fed_hex, rec)| {
                let retired_ids: BTreeSet<u32> = rec
                    .info
                    .trees
                    .retired_trees
                    .iter()
                    .map(|t| t.tree_id)
                    .collect();
                let mut unspent_grains = 0u64;
                let mut pending_send_grains = 0u64;
                let mut unclaimed_sent_grains = 0u64;
                let mut pending_melt_grains = 0u64;
                let mut unspent_note_count = 0usize;
                let mut retired_tree_note_count = 0usize;
                let mut retired_tree_grains = 0u64;
                for n in &self.data.notes {
                    if n.fed_id != rec.info.federation_id {
                        continue;
                    }
                    match n.state {
                        WalletNoteState::Unspent => {
                            unspent_grains = unspent_grains.saturating_add(n.amount);
                            unspent_note_count += 1;
                            if retired_ids.contains(&n.tree_id) {
                                retired_tree_note_count += 1;
                                retired_tree_grains = retired_tree_grains.saturating_add(n.amount);
                            }
                        }
                        WalletNoteState::PendingSend { .. } => {
                            pending_send_grains = pending_send_grains.saturating_add(n.amount);
                        }
                        WalletNoteState::PendingMelt { .. } => {
                            pending_melt_grains = pending_melt_grains.saturating_add(n.amount);
                        }
                        WalletNoteState::Spent => {}
                    }
                }
                for st in self.data.sent_tokens.values() {
                    if st.fed_id == rec.info.federation_id && st.state == SentTokenState::Unclaimed
                    {
                        unclaimed_sent_grains =
                            unclaimed_sent_grains.saturating_add(st.amount_grains);
                    }
                }
                FederationBalance {
                    federation_id: fed_hex.clone(),
                    network: rec.info.network,
                    unspent_grains,
                    pending_send_grains,
                    unclaimed_sent_grains,
                    pending_melt_grains,
                    soft_balance_cap_grains: rec.soft_balance_cap_grains,
                    unspent_note_count,
                    retired_tree_note_count,
                    retired_tree_grains,
                    guardian_urls: rec.guardian_urls.clone(),
                }
            })
            .collect()
    }

    /// Return total unspent balance (grains) on a single joined federation.
    pub fn balance_for_federation(&self, fed_id: &Hash32) -> u64 {
        self.data
            .notes
            .iter()
            .filter(|n| n.fed_id == *fed_id && n.state == WalletNoteState::Unspent)
            .map(|n| n.amount)
            .sum()
    }

    /// Return unspent notes on a federation.
    pub fn unspent_notes(&self, fed_id: &Hash32) -> Vec<WalletNote> {
        self.data
            .notes
            .iter()
            .filter(|n| n.fed_id == *fed_id && n.state == WalletNoteState::Unspent)
            .cloned()
            .collect()
    }

    fn http_client(&self) -> WalletResult<reqwest::Client> {
        if let Some(client) = self.http_client.get() {
            return Ok(client.clone());
        }
        let built = build_http_client()?;
        Ok(self.http_client.get_or_init(|| built).clone())
    }

    fn privacy_http_client(&self) -> WalletResult<reqwest::Client> {
        if let Some(client) = self.privacy_http_client.get() {
            return Ok(client.clone());
        }
        let built = build_privacy_http_client()?;
        Ok(self.privacy_http_client.get_or_init(|| built).clone())
    }

    /// Return a `FederationClient` configured with all `N` failover guardian URLs for `fed_id`,
    /// reusing this wallet's shared `reqwest::Client` TLS config & HTTP keep-alive pool while
    /// isolating §8.5 privacy read queries on a non-pooled client.
    pub fn client_for(&self, fed_id: &Hash32) -> WalletResult<FederationClient> {
        FederationClient::with_http_clients(
            self.http_client()?,
            self.privacy_http_client()?,
            self.federation_rec(fed_id)?.guardian_urls.clone(),
        )
    }

    /// Return the highest ML-DSA-65 quorum-attested `epoch_timestamp` persisted for `fed_id` (C9).
    pub fn attested_epoch_timestamp(&self, fed_id: &Hash32) -> WalletResult<u64> {
        Ok(self.federation_rec(fed_id)?.last_attested_epoch_timestamp)
    }

    /// Join a federation using one or more bootstrap guardian URLs:
    /// - Fetches `GET /v1/info` with failover,
    /// - Verifies `info.network == self.network`,
    /// - Enforces strict BFT quorum-intersection `3M > 2N` (`validate_federation_quorum`),
    /// - Validates guardian descriptors (`validate_guardian_descriptors`) & `compute_federation_id`,
    /// - When `N > 1`, cross-checks `/v1/info` and `compute_federation_id` across `>= M` distinct guardians,
    /// - Fetches `GET /v1/merkle/root/{active_tree_id}` across `>= N - M + 1` distinct guardians,
    ///   verifies `$M$-of-$N$` ML-DSA-65 attestation & `state == Active`, and persists monotonic
    ///   `(last_attested_epoch_id, last_attested_epoch_timestamp)`,
    /// - Registers all `N` guardian URLs and soft balance cap.
    pub async fn join_federation(
        &mut self,
        bootstrap_urls: &[String],
        soft_balance_cap_grains: Option<u64>,
    ) -> WalletResult<FederationInfo> {
        let http = self.http_client()?;
        let privacy_http = self.privacy_http_client()?;
        let bootstrap_client = FederationClient::with_http_clients(
            http.clone(),
            privacy_http.clone(),
            bootstrap_urls.to_vec(),
        )?;
        let mut reachable_bootstrap_urls = Vec::new();
        let mut initial_info: Option<FederationInfo> = None;
        let mut last_err: Option<WalletError> = None;

        for idx in 0..bootstrap_client.urls().len() {
            match bootstrap_client.info_at(idx).await {
                Ok(cand) => {
                    self.validate_single_info(&cand, None)?;
                    if let Some(ref first) = initial_info {
                        if cand.federation_id != first.federation_id {
                            return Err(WalletError::InvalidFederation(format!(
                                "bootstrap URLs disagree on federation_id: {} vs {}",
                                hex::encode(first.federation_id),
                                hex::encode(cand.federation_id)
                            )));
                        }
                    } else {
                        initial_info = Some(cand);
                    }
                    reachable_bootstrap_urls.push(bootstrap_client.urls()[idx].clone());
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }

        let mut info = initial_info.ok_or_else(|| {
            last_err.unwrap_or_else(|| {
                WalletError::Transport("no reachable bootstrap guardian URLs".into())
            })
        })?;

        let max_guardians = info.custody.guardians_total as usize;
        let mut advertised_urls = Vec::new();
        let mut advertised_seen = BTreeSet::new();
        for g in &info.custody.guardians {
            if let Some(norm) = normalize_guardian_url(&g.url) {
                if advertised_seen.insert(norm.clone()) {
                    advertised_urls.push(norm);
                }
            }
        }

        let mut bootstrap_norm = Vec::new();
        let mut bootstrap_seen = BTreeSet::new();
        for u in &reachable_bootstrap_urls {
            if let Some(norm) = normalize_guardian_url(u) {
                if bootstrap_seen.insert(norm.clone()) {
                    bootstrap_norm.push(norm);
                }
            }
        }

        // Resolve the guardian URL set without allowing URL-alias vote inflation past `N`:
        // - In 1-of-1 dev/single-node mode, keep the reachable bootstrap URL directly (dev nodes
        //   may advertise a placeholder URL without the ephemeral bind port).
        // - In federated mode (`N > 1`), if all `N` guardians advertise distinct normalized URLs,
        //   use them exclusively so an aliased bootstrap URL (e.g. `localhost` vs `127.0.0.1`)
        //   cannot inflate `urls.len()` past `N` and double-count votes in quorum fanouts.
        let urls = if max_guardians == 1 {
            bootstrap_norm.into_iter().take(1).collect()
        } else if advertised_urls.len() == max_guardians && max_guardians > 1 {
            advertised_urls
        } else {
            let mut combined = Vec::new();
            let mut seen = BTreeSet::new();
            for u in bootstrap_norm.iter().chain(advertised_urls.iter()) {
                if seen.insert(u.clone()) {
                    combined.push(u.clone());
                }
            }
            if combined.len() > max_guardians && max_guardians > 0 {
                return Err(WalletError::InvalidFederation(format!(
                    "resolved {} distinct guardian URLs > guardians_total {max_guardians} (possible URL alias duplication)",
                    combined.len()
                )));
            }
            if bootstrap_norm.len() >= 2 && combined.len() < info.custody.threshold as usize {
                return Err(WalletError::InvalidFederation(format!(
                    "resolved only {} distinct guardian URLs < threshold {} in federated mode",
                    combined.len(),
                    info.custody.threshold
                )));
            }
            combined
        };

        validate_guardian_url_lengths(&urls)?;

        let fed_client = FederationClient::with_http_clients(http, privacy_http, urls.clone())?;
        if urls.len() > 1 {
            info = self
                .fetch_quorum_verified_info(&fed_client, Some(&info.federation_id))
                .await?;
        }

        let root_resp = fetch_attested_latest_root_with_client(&fed_client, &info).await?;
        info.epoch_id = root_resp.epoch_id;
        info.epoch_timestamp = root_resp.epoch_timestamp;

        let fed_key = hex::encode(info.federation_id);
        let (existing_cap, existing_subtrees, prev_epoch_id, prev_epoch_ts) = self
            .data
            .federations
            .get(&fed_key)
            .map(|r| {
                (
                    Some(r.soft_balance_cap_grains),
                    r.cached_subtrees.clone(),
                    r.last_attested_epoch_id,
                    r.last_attested_epoch_timestamp,
                )
            })
            .unwrap_or((None, BTreeMap::new(), 0, 0));

        if root_resp.epoch_id < prev_epoch_id || root_resp.epoch_timestamp < prev_epoch_ts {
            return Err(WalletError::InvalidAttestation(format!(
                "attested root regression on join: got (epoch_id={}, ts={}) < persisted (epoch_id={}, ts={})",
                root_resp.epoch_id, root_resp.epoch_timestamp, prev_epoch_id, prev_epoch_ts
            )));
        }

        let cap = soft_balance_cap_grains
            .or(existing_cap)
            .unwrap_or(self.data.default_soft_balance_cap_grains);

        self.data.federations.insert(
            fed_key,
            FederationRecord {
                info: info.clone(),
                guardian_urls: urls,
                soft_balance_cap_grains: cap,
                cached_subtrees: existing_subtrees,
                last_attested_epoch_id: root_resp.epoch_id,
                last_attested_epoch_timestamp: root_resp.epoch_timestamp,
            },
        );
        self.save()?;
        Ok(info)
    }

    /// Query `GET /v1/merkle/root/{active_tree_id}` across `>= (N - M + 1)` distinct guardians
    /// (up to `M`), verify `$M$-of-$N$` ML-DSA-65 signatures and `state == Active`, select the
    /// maximum `(epoch_id, epoch_timestamp)`, and enforce monotonic persistence in `FederationRecord`
    /// to prevent stale-root replay and unattested timestamp spoofing (C9).
    pub async fn fetch_attested_latest_root(
        &mut self,
        fed_id: &Hash32,
        info: &FederationInfo,
    ) -> WalletResult<MerkleRootResponse> {
        let client = self.client_for(fed_id)?;
        let best = fetch_attested_latest_root_with_client(&client, info)
            .await?
            .into_inner();

        let rec = self.federation_rec_mut(fed_id)?;
        if best.epoch_id < rec.last_attested_epoch_id
            || best.epoch_timestamp < rec.last_attested_epoch_timestamp
        {
            return Err(WalletError::InvalidAttestation(format!(
                "attested root regression: got (epoch_id={}, ts={}) < persisted (epoch_id={}, ts={})",
                best.epoch_id,
                best.epoch_timestamp,
                rec.last_attested_epoch_id,
                rec.last_attested_epoch_timestamp
            )));
        }
        rec.last_attested_epoch_id = best.epoch_id;
        rec.last_attested_epoch_timestamp = best.epoch_timestamp;
        Ok(best)
    }

    async fn fetch_quorum_verified_info(
        &self,
        client: &FederationClient,
        expected_fed_id: Option<&Hash32>,
    ) -> WalletResult<FederationInfo> {
        fetch_quorum_verified_info_for_network(self.data.network, client, expected_fed_id).await
    }

    fn validate_single_info(
        &self,
        info: &FederationInfo,
        expected_fed_id: Option<&Hash32>,
    ) -> WalletResult<()> {
        validate_single_info_for_network(self.data.network, info, expected_fed_id)
    }

    /// Refresh `/v1/info` (quorum-verified fees when `N > 1`) and verify the active tree's
    /// `$M$-of-$N$` ML-DSA-65 root attestation across `>= N - M + 1` guardians, replacing
    /// unattested `info.epoch_timestamp` with the monotonically persisted attested timestamp (C9).
    pub async fn sync_federation(&mut self, fed_id: &Hash32) -> WalletResult<FederationInfo> {
        let (info, _root) = self.sync_federation_internal(fed_id, true).await?;
        Ok(info)
    }

    /// Internal federation sync that overlaps `/v1/info` and `/v1/merkle/root/{active_tree_id}`
    /// concurrently when `cached_info.epoch_id > 0` (falling back cleanly if `active_tree_id`
    /// rotated), returns both the attested `FederationInfo` and `MerkleRootResponse`, and skips
    /// redundant disk writes when nothing changed.
    async fn sync_federation_internal(
        &mut self,
        fed_id: &Hash32,
        persist: bool,
    ) -> WalletResult<(FederationInfo, VerifiedMerkleRoot)> {
        let cached_info = self.federation_info(fed_id)?;
        let client = self.client_for(fed_id)?;

        let (mut info, root_resp) = if cached_info.epoch_id > 0 {
            let (info_res, spec_root_res) = tokio::join!(
                self.fetch_quorum_verified_info(&client, Some(fed_id)),
                fetch_attested_latest_root_with_client(&client, &cached_info),
            );
            let info = info_res?;
            let root_resp = if info.trees.active_tree_id == cached_info.trees.active_tree_id {
                let spec_root = spec_root_res?;
                reverify_root_if_guardians_changed(&info, &cached_info, spec_root)?
            } else {
                fetch_attested_latest_root_with_client(&client, &info).await?
            };
            (info, root_resp)
        } else {
            let info = self
                .fetch_quorum_verified_info(&client, Some(fed_id))
                .await?;
            let root_resp = fetch_attested_latest_root_with_client(&client, &info).await?;
            (info, root_resp)
        };

        let changed = self.apply_synced_federation(fed_id, &mut info, &root_resp)?;
        if persist && changed {
            self.save()?;
        }
        Ok((info, root_resp))
    }

    /// Concurrently run M13/H9 note state reconciliation (`/v1/checkstate` for unspent notes,
    /// skipped with 0 network calls if none) alongside quorum `/v1/info` + attested `/v1/merkle/root`,
    /// collapsing 3 sequential WAN round-trips into 1 parallel RTT and at most 1 disk save.
    async fn sync_notes_and_federation(
        &mut self,
        fed_id: &Hash32,
    ) -> WalletResult<(FederationInfo, VerifiedMerkleRoot)> {
        let mut by_tree: BTreeMap<u32, Vec<(usize, Hash32)>> = BTreeMap::new();
        for (idx, n) in self.data.notes.iter().enumerate() {
            if n.fed_id == *fed_id && n.state == WalletNoteState::Unspent {
                let nf = n.nullifier()?;
                by_tree.entry(n.tree_id).or_default().push((idx, nf));
            }
        }

        let cached_info = self.federation_info(fed_id)?;
        let client = self.client_for(fed_id)?;

        let checkstate_fut = async {
            let mut updates: Vec<(usize, Option<NullifierState>)> = Vec::new();
            for (tree_id, items) in &by_tree {
                let nfs: Vec<Hash32> = items.iter().map(|(_, nf)| *nf).collect();
                let states = self
                    .checkstate_quorum_agreed(fed_id, *tree_id, &nfs)
                    .await?;
                for ((note_idx, _), st) in items.iter().zip(states) {
                    updates.push((*note_idx, st));
                }
            }
            Ok::<_, WalletError>(updates)
        };

        let (checkstate_res, info_res, spec_root_opt) = if cached_info.epoch_id > 0 {
            let (cs, inf, rt) = tokio::join!(
                checkstate_fut,
                self.fetch_quorum_verified_info(&client, Some(fed_id)),
                fetch_attested_latest_root_with_client(&client, &cached_info),
            );
            (cs, inf, Some(rt))
        } else {
            let (cs, inf) = tokio::join!(
                checkstate_fut,
                self.fetch_quorum_verified_info(&client, Some(fed_id)),
            );
            (cs, inf, None)
        };

        // Preserve exact error precedence: checkstate -> info -> root.
        let note_updates = checkstate_res?;
        let mut info = info_res?;
        let root_resp = match spec_root_opt {
            Some(spec_root_res)
                if info.trees.active_tree_id == cached_info.trees.active_tree_id =>
            {
                let spec_root = spec_root_res?;
                reverify_root_if_guardians_changed(&info, &cached_info, spec_root)?
            }
            _ => fetch_attested_latest_root_with_client(&client, &info).await?,
        };

        // Validate & apply federation state BEFORE mutating note states so an attestation
        // regression error never leaves in-memory note states diverged from disk.
        let fed_changed = self.apply_synced_federation(fed_id, &mut info, &root_resp)?;
        let mut marked_spent = 0usize;
        for (note_idx, st) in note_updates {
            if matches!(st, Some(NullifierState::Spent | NullifierState::Pruned)) {
                self.data.notes[note_idx].state = WalletNoteState::Spent;
                marked_spent += 1;
            }
        }
        if marked_spent > 0 || fed_changed {
            self.save()?;
        }
        Ok((info, root_resp))
    }

    fn apply_synced_federation(
        &mut self,
        fed_id: &Hash32,
        info: &mut FederationInfo,
        root_resp: &VerifiedMerkleRoot,
    ) -> WalletResult<bool> {
        let rec = self.federation_rec_mut(fed_id)?;
        if root_resp.epoch_id < rec.last_attested_epoch_id
            || root_resp.epoch_timestamp < rec.last_attested_epoch_timestamp
        {
            return Err(WalletError::InvalidAttestation(format!(
                "attested root regression: got (epoch_id={}, ts={}) < persisted (epoch_id={}, ts={})",
                root_resp.epoch_id,
                root_resp.epoch_timestamp,
                rec.last_attested_epoch_id,
                rec.last_attested_epoch_timestamp
            )));
        }

        // C9: NEVER trust unattested `info.epoch_timestamp` — overwrite with ML-DSA-65 attested values!
        info.epoch_id = root_resp.epoch_id;
        info.epoch_timestamp = root_resp.epoch_timestamp;

        let changed = rec.info != *info
            || rec.last_attested_epoch_id != root_resp.epoch_id
            || rec.last_attested_epoch_timestamp != root_resp.epoch_timestamp;
        rec.last_attested_epoch_id = root_resp.epoch_id;
        rec.last_attested_epoch_timestamp = root_resp.epoch_timestamp;
        rec.info = info.clone();
        Ok(changed)
    }

    fn enforce_soft_cap(&self, fed_id: &Hash32, incoming_grains: u64) -> WalletResult<()> {
        let cap = self.federation_rec(fed_id)?.soft_balance_cap_grains;
        let current = self.balance_for_federation(fed_id);
        if current.saturating_add(incoming_grains) > cap {
            return Err(WalletError::SoftBalanceCapExceeded {
                fed_id: hex::encode(fed_id),
                current_grains: current,
                incoming_grains,
                cap_grains: cap,
            });
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Minting (Scruple L1 -> eCash)
    // -----------------------------------------------------------------------

    fn allocate_mint_claim_key_index(&mut self, fed_id: &Hash32) -> WalletResult<u32> {
        let fed_key = hex::encode(fed_id);
        let entry = self.data.mint_claim_counters.entry(fed_key).or_insert(0);
        let idx = *entry;
        *entry = idx.checked_add(1).ok_or_else(|| {
            WalletError::InvalidArgument("mint claim key derivation counter exhausted".into())
        })?;
        self.save()?;
        Ok(idx)
    }

    fn resolve_mint_claim_secret(
        &self,
        fed_id: &Hash32,
        quote: &MintQuote,
        explicit_claim_key_index: Option<u32>,
    ) -> WalletResult<(Option<u32>, Zeroizing<Vec<u8>>)> {
        let expected_pk = quote.claim_pubkey.ok_or_else(|| {
            WalletError::InvalidResponse(format!(
                "mint quote {} has no bound claim_pubkey and cannot be minted",
                quote.quote_id
            ))
        })?;
        let mut candidates = Vec::with_capacity(4);
        if let Some(idx) = explicit_claim_key_index {
            candidates.push(idx);
        }
        if let Some(idx) = self
            .data
            .pending_mint_quotes
            .get(&quote.quote_id)
            .and_then(|r| r.claim_key_index)
        {
            if !candidates.contains(&idx) {
                candidates.push(idx);
            }
        }
        if let Some(parent_id) = quote.quote_id.split("_ext_").next() {
            if parent_id != quote.quote_id {
                if let Some(idx) = self
                    .data
                    .pending_mint_quotes
                    .get(parent_id)
                    .and_then(|r| r.claim_key_index)
                {
                    if !candidates.contains(&idx) {
                        candidates.push(idx);
                    }
                }
                if let Some(idx) = self
                    .data
                    .recent_issued_mint_quotes
                    .get(parent_id)
                    .and_then(|r| r.claim_key_index)
                {
                    if !candidates.contains(&idx) {
                        candidates.push(idx);
                    }
                }
            }
        }
        if let Some(idx) = self
            .data
            .recent_issued_mint_quotes
            .get(&quote.quote_id)
            .and_then(|r| r.claim_key_index)
        {
            if !candidates.contains(&idx) {
                candidates.push(idx);
            }
        }
        for idx in &candidates {
            let (pk, sk) = derive_mint_claim_keypair(&self.master_seed, fed_id, *idx);
            if pk == expected_pk {
                return Ok((Some(*idx), sk));
            }
        }
        let fed_key = hex::encode(fed_id);
        let current = self
            .data
            .mint_claim_counters
            .get(&fed_key)
            .copied()
            .unwrap_or(0);

        // Scan outward from `current` (no artificial 32-index ceiling) so both high-counter
        // wallets and BIP-39 restored wallets resolve indices near or below `current` cleanly,
        // while keeping total SQIsign key derivations bounded by `MAX_MINT_CLAIM_SCAN_BUDGET`.
        let mut scan_order: Vec<u32> = Vec::with_capacity(MAX_MINT_CLAIM_SCAN_BUDGET as usize);
        let mut seen = BTreeSet::new();
        for &c in &candidates {
            seen.insert(c);
        }
        let mut push_idx = |idx: u32| -> bool {
            if (scan_order.len() as u32) >= MAX_MINT_CLAIM_SCAN_BUDGET {
                return false;
            }
            if seen.insert(idx) {
                scan_order.push(idx);
            }
            (scan_order.len() as u32) < MAX_MINT_CLAIM_SCAN_BUDGET
        };
        push_idx(current);
        for offset in 1..=DEFAULT_MINT_CLAIM_SCAN_RADIUS {
            if let Some(below) = current.checked_sub(offset) {
                if !push_idx(below) {
                    break;
                }
            }
            if let Some(above) = current.checked_add(offset) {
                if !push_idx(above) {
                    break;
                }
            }
        }
        if current > DEFAULT_MINT_CLAIM_SCAN_RADIUS {
            for below in (0..current - DEFAULT_MINT_CLAIM_SCAN_RADIUS).rev() {
                if !push_idx(below) {
                    break;
                }
            }
        }
        for idx in scan_order {
            let (pk, sk) = derive_mint_claim_keypair(&self.master_seed, fed_id, idx);
            if pk == expected_pk {
                return Ok((Some(idx), sk));
            }
        }
        Err(WalletError::InvalidArgument(format!(
            "wallet does not own the SQIsign claim_pubkey bound to mint quote {}",
            quote.quote_id
        )))
    }

    /// Request an L1 `xsl2:` deposit quote from `fed_id`, binding a fresh per-quote SQIsign
    /// `claim_pubkey`, enforcing soft balance cap, network, v2 multisig address version in
    /// federated mode, and `>= M` guardian quorum cross-check (C7).
    pub async fn mint_quote(
        &mut self,
        fed_id: &Hash32,
        amount_grains: u64,
    ) -> WalletResult<MintQuote> {
        if amount_grains < DUST_FLOOR {
            return Err(WalletError::InvalidArgument(format!(
                "mint amount {amount_grains} below DUST_FLOOR ({DUST_FLOOR})"
            )));
        }
        self.enforce_soft_cap(fed_id, amount_grains)?;
        let rec_info = self.federation_info(fed_id)?;
        let client = self.client_for(fed_id)?;
        let claim_key_index = self.allocate_mint_claim_key_index(fed_id)?;
        let (claim_pubkey, _claim_sk) =
            derive_mint_claim_keypair(&self.master_seed, fed_id, claim_key_index);
        let quote = client
            .create_mint_quote(&MintQuoteRequest {
                amount_grains,
                claim_pubkey,
            })
            .await?;

        let (addr_ver, _addr_hash) = parse_bech32m_for_network(&quote.address, self.data.network)?;
        if rec_info.custody.mode == CustodyMode::FederatedXsl2Tiered
            && addr_ver != ADDR_VERSION_MULTISIG_SQISIGN_L1
        {
            return Err(WalletError::InvalidResponse(format!(
                "mint quote address version {addr_ver} is not v2 multisig (expected ADDR_VERSION_MULTISIG_SQISIGN_L1={ADDR_VERSION_MULTISIG_SQISIGN_L1}) for FederatedXsl2Tiered custody"
            )));
        }
        if quote.amount_grains != amount_grains {
            return Err(WalletError::InvalidResponse(format!(
                "mint quote amount_grains {} does not match requested {amount_grains}",
                quote.amount_grains
            )));
        }
        if quote.claim_pubkey != Some(claim_pubkey) {
            return Err(WalletError::InvalidResponse(
                "mint quote claim_pubkey does not match requested SQIsign claim_pubkey".into(),
            ));
        }

        // C7: Verify >= M distinct valid ML-DSA-65 guardian signatures over
        // (fed_id, quote_id, address, amount_grains, expiry_unix, claim_pubkey) before accepting the deposit address.
        verify_mint_quote_sigs(&rec_info, &quote)?;

        if client.urls().len() > 1 {
            let threshold = rec_info.custody.threshold as usize;
            let qid = quote.quote_id.clone();
            cross_check_quote_quorum(
                &client,
                threshold,
                &[100, 250, 500],
                move |c, idx| {
                    let qid = qid.clone();
                    async move { c.get_mint_quote_at(&qid, idx).await }
                },
                |q_i| {
                    q_i.quote_id == quote.quote_id
                        && q_i.address == quote.address
                        && q_i.amount_grains == quote.amount_grains
                        && q_i.expiry_unix == quote.expiry_unix
                        && q_i.claim_pubkey == quote.claim_pubkey
                        && (q_i.guardian_sigs == quote.guardian_sigs
                            || verify_mint_quote_sigs(&rec_info, q_i).is_ok())
                },
                format!(
                    "mint quote {} failed >= M ({threshold}) distinct guardian cross-check on (quote_id, address, amount_grains, expiry_unix, claim_pubkey) with valid ML-DSA-65 signatures",
                    quote.quote_id
                ),
            )
            .await?;
        }

        self.data.pending_mint_quotes.insert(
            quote.quote_id.clone(),
            PendingMintQuoteRecord {
                fed_id: *fed_id,
                quote: quote.clone(),
                allocated_counter: None,
                claim_key_index: Some(claim_key_index),
            },
        );
        self.save()?;
        Ok(quote)
    }

    /// Read-only quorum fetch & ML-DSA-65 signature verification for a mint quote (without mutating
    /// `pending_mint_quotes` or rewriting `wallet.json`).
    async fn fetch_mint_quote_quorum(
        &self,
        fed_id: &Hash32,
        quote_id: &str,
    ) -> WalletResult<MintQuote> {
        let rec_info = self.federation_info(fed_id)?;
        let client = self.client_for(fed_id)?;
        if client.urls().len() == 1 {
            let q = client.get_mint_quote_at(quote_id, 0).await?;
            if q.quote_id != quote_id {
                return Err(WalletError::InvalidResponse(format!(
                    "poll_mint_quote returned quote_id {:?}, expected {quote_id:?}",
                    q.quote_id
                )));
            }
            verify_mint_quote_sigs(&rec_info, &q)?;
            Ok(q)
        } else {
            let qid = quote_id.to_string();
            let mut set = spawn_guardian_fanout(&client, move |c, idx| {
                let qid = qid.clone();
                async move { c.get_mint_quote_at(&qid, idx).await }
            });

            let mut best_quote: Option<MintQuote> = None;
            let mut last_err: Option<WalletError> = None;
            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok(Ok(q)) => {
                        if q.quote_id != quote_id {
                            last_err = Some(WalletError::InvalidResponse(format!(
                                "poll_mint_quote returned quote_id {:?}, expected {quote_id:?}",
                                q.quote_id
                            )));
                            continue;
                        }
                        let already_verified = best_quote.as_ref().is_some_and(|cur| {
                            cur.quote_id == q.quote_id
                                && cur.address == q.address
                                && cur.amount_grains == q.amount_grains
                                && cur.expiry_unix == q.expiry_unix
                                && cur.claim_pubkey == q.claim_pubkey
                                && cur.guardian_sigs == q.guardian_sigs
                        });
                        if !already_verified {
                            if let Err(e) = verify_mint_quote_sigs(&rec_info, &q) {
                                last_err = Some(e);
                                continue;
                            }
                        }
                        let is_better = match &best_quote {
                            None => true,
                            Some(cur) => {
                                (
                                    mint_quote_state_rank(q.state),
                                    q.confirmations,
                                    q.credited_grains,
                                    q.additional_quote_ids.len(),
                                ) > (
                                    mint_quote_state_rank(cur.state),
                                    cur.confirmations,
                                    cur.credited_grains,
                                    cur.additional_quote_ids.len(),
                                )
                            }
                        };
                        if is_better {
                            best_quote = Some(q);
                        }
                    }
                    Ok(Err(e)) => last_err = Some(e),
                    Err(e) => {
                        last_err = Some(WalletError::Transport(format!(
                            "poll_mint_quote task join error: {e}"
                        )));
                    }
                }
            }

            best_quote.ok_or_else(|| {
                last_err.unwrap_or_else(|| {
                    WalletError::Transport(format!(
                        "no guardian returned a valid attested mint quote for {quote_id}"
                    ))
                })
            })
        }
    }

    /// Poll the status of an existing L1 deposit quote, verifying its `$M$-of-$N$` ML-DSA-65
    /// guardian attestation signatures (C7).
    pub async fn poll_mint_quote(
        &mut self,
        fed_id: &Hash32,
        quote_id: &str,
    ) -> WalletResult<MintQuote> {
        let quote = self.fetch_mint_quote_quorum(fed_id, quote_id).await?;
        let existing = self.data.pending_mint_quotes.get(&quote.quote_id);
        let existing_counter = existing.and_then(|r| r.allocated_counter);
        let existing_claim_key_index = existing.and_then(|r| r.claim_key_index);
        self.data.pending_mint_quotes.insert(
            quote.quote_id.clone(),
            PendingMintQuoteRecord {
                fed_id: *fed_id,
                quote: quote.clone(),
                allocated_counter: existing_counter,
                claim_key_index: existing_claim_key_index,
            },
        );
        self.save()?;
        Ok(quote)
    }

    /// Mint eCash notes for a `PAID` (or already-`ISSUED` retry after lost HTTP response!)
    /// deposit quote, automatically following `additional_quote_ids` when the primary quote is
    /// already `ISSUED` and a top-up / auto-split supplemental quote is `PAID`.
    pub async fn mint(
        &mut self,
        fed_id: &Hash32,
        quote_id: &str,
    ) -> WalletResult<(WalletNote, MintResponse)> {
        self.mint_with_optional_claim_index(fed_id, quote_id, None)
            .await
    }

    /// Mint eCash notes for a `PAID` deposit quote using an explicit SQIsign `claim_key_index`
    /// hint (useful after BIP-39 restore if the quote's derivation index lies outside the default
    /// automatic scan window).
    pub async fn mint_with_claim_key_index(
        &mut self,
        fed_id: &Hash32,
        quote_id: &str,
        claim_key_index: u32,
    ) -> WalletResult<(WalletNote, MintResponse)> {
        self.mint_with_optional_claim_index(fed_id, quote_id, Some(claim_key_index))
            .await
    }

    async fn mint_with_optional_claim_index(
        &mut self,
        fed_id: &Hash32,
        quote_id: &str,
        explicit_claim_key_index: Option<u32>,
    ) -> WalletResult<(WalletNote, MintResponse)> {
        let quote = self.poll_mint_quote(fed_id, quote_id).await?;
        if quote.state == MintQuoteState::Issued && !self.has_allocated_mint_counter(quote_id) {
            if let Some(sup) = self
                .find_mintable_supplemental_quote(fed_id, &quote.additional_quote_ids)
                .await
            {
                return self
                    .mint_exact_with_quote(fed_id, sup, explicit_claim_key_index)
                    .await;
            }
            return Err(WalletError::InvalidArgument(format!(
                "mint quote {quote_id} is already Issued and has no PAID supplemental quotes"
            )));
        }

        self.mint_exact_with_quote(fed_id, quote, explicit_claim_key_index)
            .await
    }

    async fn find_mintable_supplemental_quote(
        &self,
        fed_id: &Hash32,
        additional_quote_ids: &[String],
    ) -> Option<MintQuote> {
        for sup_id in additional_quote_ids {
            // Skip transient 404s, under-attested pre-commit supplementals, or bogus IDs advertised
            // by a lagging/faulty guardian rather than aborting discovery outright.
            let Ok(sup) = self.fetch_mint_quote_quorum(fed_id, sup_id).await else {
                continue;
            };
            if sup.state == MintQuoteState::Paid
                || (sup.state == MintQuoteState::Issued && self.has_allocated_mint_counter(sup_id))
            {
                return Some(sup);
            }
        }
        None
    }

    fn allocate_and_persist_mint_counter(
        &mut self,
        fed_id: &Hash32,
        quote: &MintQuote,
        tree_id: u32,
        claim_key_index: Option<u32>,
    ) -> WalletResult<u32> {
        let counter = self.data.counters.allocate_next(fed_id, tree_id)?;
        self.data
            .pending_mint_quotes
            .entry(quote.quote_id.clone())
            .and_modify(|pq| {
                pq.quote = quote.clone();
                pq.allocated_counter = Some((tree_id, counter));
                if pq.claim_key_index.is_none() {
                    pq.claim_key_index = claim_key_index;
                }
            })
            .or_insert_with(|| PendingMintQuoteRecord {
                fed_id: *fed_id,
                quote: quote.clone(),
                allocated_counter: Some((tree_id, counter)),
                claim_key_index,
            });
        self.save()?;
        Ok(counter)
    }

    fn build_mint_request(
        &self,
        fed_id: &Hash32,
        quote_id: &str,
        tree_id: u32,
        counter: u32,
        credited: u64,
        claim_sk: &[u8],
    ) -> WalletResult<(MintRequest, DerivedHdOutput)> {
        let derived = self.derive_hd_output(fed_id, tree_id, counter, credited)?;
        let outputs = vec![MintOutputSpec {
            amount: credited,
            lock_hash: BEARER_LOCK_HASH,
            note_id: derived.note_id,
            recovery_hint: Some(derived.recovery_hint.clone()),
        }];
        let digest = compute_mint_claim_digest(fed_id, quote_id, tree_id, credited, &outputs);
        let claim_sig = sign_message(claim_sk, &digest)?;
        let req = MintRequest {
            quote_id: quote_id.to_string(),
            tree_id,
            outputs,
            claim_sig: Some(claim_sig),
        };
        Ok((req, derived))
    }

    async fn mint_exact_with_quote(
        &mut self,
        fed_id: &Hash32,
        quote: MintQuote,
        explicit_claim_key_index: Option<u32>,
    ) -> WalletResult<(WalletNote, MintResponse)> {
        let quote_id = quote.quote_id.as_str();
        let has_allocated = self.has_allocated_mint_counter(quote_id);

        // Allow `Issued` when we already persisted an `allocated_counter` so a lost HTTP response
        // cleanly recovers the cached `MintResponse` via idempotent retry!
        if quote.state != MintQuoteState::Paid
            && !(quote.state == MintQuoteState::Issued && has_allocated)
        {
            return Err(WalletError::InvalidArgument(format!(
                "mint quote {quote_id} is {:?}, expected PAID",
                quote.state
            )));
        }
        let (resolved_claim_key_index, claim_sk) =
            self.resolve_mint_claim_secret(fed_id, &quote, explicit_claim_key_index)?;
        if let Some(idx) = resolved_claim_key_index {
            let fed_key = hex::encode(fed_id);
            let entry = self.data.mint_claim_counters.entry(fed_key).or_insert(0);
            let min_next = idx.saturating_add(1);
            if *entry < min_next {
                *entry = min_next;
            }
        }
        let credited = quote.credited_grains;
        if quote.state == MintQuoteState::Paid {
            self.enforce_soft_cap(fed_id, credited)?;
        }

        let (info, _root_resp) = self.sync_federation_internal(fed_id, true).await?;
        let client = self.client_for(fed_id)?;

        // Reuse previously allocated `(tree_id, counter)` for this quote_id on retry (idempotent mint!),
        // or allocate & persist a fresh monotonic counter BEFORE submitting.
        let (mut tree_id, mut counter) = match self
            .data
            .pending_mint_quotes
            .get(quote_id)
            .and_then(|r| r.allocated_counter)
        {
            Some(prev) => prev,
            None => {
                let tid = info.trees.active_tree_id;
                let c = self.allocate_and_persist_mint_counter(
                    fed_id,
                    &quote,
                    tid,
                    resolved_claim_key_index,
                )?;
                (tid, c)
            }
        };

        let (req, mut derived) = self.build_mint_request(
            fed_id,
            quote_id,
            tree_id,
            counter,
            credited,
            claim_sk.as_ref(),
        )?;

        let (resp, mint_guardian) = match client.mint_with_guardian(&req).await {
            Ok(r) => r,
            Err(err)
                if tree_id != info.trees.active_tree_id && is_tree_rotation_rejection(&err) =>
            {
                // H6: Original attempt never committed before tree rotation — re-allocate on new
                // `active_tree_id`, persist, and retry cleanly!
                tree_id = info.trees.active_tree_id;
                counter = self.allocate_and_persist_mint_counter(
                    fed_id,
                    &quote,
                    tree_id,
                    resolved_claim_key_index,
                )?;
                let (retry_req, retry_derived) = self.build_mint_request(
                    fed_id,
                    quote_id,
                    tree_id,
                    counter,
                    credited,
                    claim_sk.as_ref(),
                )?;
                derived = retry_derived;
                client.mint_with_guardian(&retry_req).await?
            }
            Err(err) => return Err(err),
        };

        let mint_known_root = verify_mint_response_and_root(&info, &resp, 1)?;
        let leaf_index = *resp.leaf_indices.first().ok_or_else(|| {
            WalletError::InvalidResponse("mint response missing leaf_index".into())
        })?;

        let (path, anchor_root, _, _) = self
            .fetch_verified_subtree_path_inner(
                fed_id,
                tree_id,
                leaf_index,
                &derived.commitment,
                Some(mint_guardian),
                Some(&mint_known_root),
            )
            .await?;

        let (note, inserted) = self.insert_unspent_note_if_absent(
            *fed_id,
            tree_id,
            leaf_index,
            credited,
            BEARER_LOCK_HASH,
            *derived.secret,
            Some(counter),
            path,
            anchor_root,
        );
        self.data.pending_mint_quotes.remove(quote_id);
        if inserted && !quote_id.contains("_ext_") {
            const MAX_RECENT_ISSUED_QUOTES: usize = 64;
            self.data.recent_issued_mint_quotes.insert(
                quote_id.to_string(),
                IssuedMintQuoteRef {
                    fed_id: *fed_id,
                    monitor_until_unix: quote.monitor_until_unix,
                    claim_key_index: resolved_claim_key_index,
                },
            );
            evict_oldest_if_over(
                &mut self.data.recent_issued_mint_quotes,
                MAX_RECENT_ISSUED_QUOTES,
                |v| v.monitor_until_unix,
            );
        }
        self.save()?;
        Ok((note, resp))
    }

    /// Poll a mint quote until it transitions to `PAID` (or an already-`ISSUED` quote surfaces a
    /// `PAID` supplemental quote in `additional_quote_ids`), up to `timeout`, then mint immediately.
    pub async fn mint_wait(
        &mut self,
        fed_id: &Hash32,
        quote_id: &str,
        poll_interval: Duration,
        timeout: Duration,
    ) -> WalletResult<(WalletNote, MintResponse)> {
        let start = Instant::now();
        loop {
            let q = self.poll_mint_quote(fed_id, quote_id).await?;
            match q.state {
                MintQuoteState::Paid => return self.mint_exact_with_quote(fed_id, q, None).await,
                MintQuoteState::Issued => {
                    if self.has_allocated_mint_counter(quote_id) {
                        return self.mint_exact_with_quote(fed_id, q, None).await;
                    }
                    if let Some(sup) = self
                        .find_mintable_supplemental_quote(fed_id, &q.additional_quote_ids)
                        .await
                    {
                        return self.mint_exact_with_quote(fed_id, sup, None).await;
                    }
                    if start.elapsed() >= timeout {
                        return Err(WalletError::Timeout(format!(
                            "mint quote {quote_id} still {:?} (no PAID supplemental quotes) after {:?}",
                            q.state, timeout
                        )));
                    }
                    tokio::time::sleep(poll_interval).await;
                }
                MintQuoteState::Expired | MintQuoteState::DoubleSpendDetected => {
                    return Err(WalletError::InvalidArgument(format!(
                        "mint quote {quote_id} entered terminal state {:?}",
                        q.state
                    )));
                }
                _ => {
                    if start.elapsed() >= timeout {
                        return Err(WalletError::Timeout(format!(
                            "mint quote {quote_id} still {:?} after {:?}",
                            q.state, timeout
                        )));
                    }
                    tokio::time::sleep(poll_interval).await;
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Privacy Subtree Sync Helper (§6.1 / §8.5, bounded retry on concurrent append)
    // -----------------------------------------------------------------------

    /// Fetch and verify a note's depth-28 `MerklePath` via the 1,024-leaf privacy subtree bucket
    /// endpoint (`GET /v1/merkle/subtree/{tree_id}/{bucket_index}`), retrying up to 4 times on
    /// concurrent-append `anchor_root` shifts and caching the subtree locally.
    pub async fn fetch_verified_path_via_subtree(
        &mut self,
        fed_id: &Hash32,
        tree_id: u32,
        leaf_index: u32,
        expected_cm: &Hash32,
    ) -> WalletResult<(MerklePath, Hash32)> {
        self.fetch_verified_path_via_subtree_preferring(
            fed_id,
            tree_id,
            leaf_index,
            expected_cm,
            None,
        )
        .await
    }

    /// Like [`Self::fetch_verified_path_via_subtree`], preferring `preferred_guardian` on the
    /// first attempt so post-swap / post-mint verification reads directly from the guardian that
    /// committed the epoch instead of hitting a lagging follower (#5).
    async fn fetch_verified_path_via_subtree_preferring(
        &mut self,
        fed_id: &Hash32,
        tree_id: u32,
        leaf_index: u32,
        expected_cm: &Hash32,
        preferred_guardian: Option<usize>,
    ) -> WalletResult<(MerklePath, Hash32)> {
        let (path, root, _, _) = self
            .fetch_verified_subtree_path_inner(
                fed_id,
                tree_id,
                leaf_index,
                expected_cm,
                preferred_guardian,
                None,
            )
            .await?;
        Ok((path, root))
    }

    /// Core 1,024-leaf subtree verification helper returning both the extracted `MerklePath` and
    /// the verified `(MerkleSubtreeResponse, MerkleRootResponse)` so callers verifying multiple
    /// leaves in the same bucket (e.g. recipient + change after a swap) pay zero extra HTTP calls.
    ///
    /// When `known_root` is provided (already ML-DSA-65 verified from `SwapResponse`,
    /// `MintResponse`, or `sync_federation`), attempt 0 skips the preliminary `GET /v1/merkle/root`
    /// round-trip and only fetches `merkle_root` if a concurrent append advanced `anchor_root`.
    async fn fetch_verified_subtree_path_inner(
        &mut self,
        fed_id: &Hash32,
        tree_id: u32,
        leaf_index: u32,
        expected_cm: &Hash32,
        preferred_guardian: Option<usize>,
        known_root: Option<&VerifiedMerkleRoot>,
    ) -> WalletResult<(
        MerklePath,
        Hash32,
        MerkleSubtreeResponse,
        VerifiedMerkleRoot,
    )> {
        let client = self.client_for(fed_id)?;
        let fed_key = hex::encode(fed_id);
        let info = self.federation_info(fed_id)?;
        let mut cached_subtrees = self
            .data
            .federations
            .get(&fed_key)
            .map(|r| r.cached_subtrees.clone())
            .unwrap_or_default();
        let res = fetch_verified_subtree_path_for_fed(
            &client,
            &info,
            &mut cached_subtrees,
            tree_id,
            leaf_index,
            expected_cm,
            preferred_guardian,
            known_root,
        )
        .await;
        if let Some(rec) = self.data.federations.get_mut(&fed_key) {
            rec.cached_subtrees = cached_subtrees;
        }
        res
    }

    // -----------------------------------------------------------------------
    // Sending (Write-Ahead Crash-Safe Real STARK `/v1/swap` -> `scashA...`)
    // -----------------------------------------------------------------------

    /// Send an exact `amount_grains` bearer note on `fed_id`, persisting a write-ahead
    /// `PendingSendRecord` BEFORE proving/broadcasting, building a real STARK `/v1/swap` proof,
    /// attaching an encrypted recovery hint for sender change, and encoding `scashA...` with
    /// 4-byte BLAKE3 checksum.
    pub async fn send(
        &mut self,
        fed_id: &Hash32,
        amount_grains: u64,
        memo: &str,
    ) -> WalletResult<SendResult> {
        self.send_with_lock(fed_id, amount_grains, memo, None).await
    }

    /// Send an exact `amount_grains` note with an optional conditional P2PK or HTLC lock descriptor.
    pub async fn send_with_lock(
        &mut self,
        fed_id: &Hash32,
        amount_grains: u64,
        memo: &str,
        lock_descriptor: Option<LockDescriptor>,
    ) -> WalletResult<SendResult> {
        self.send_with_lock_and_secret(fed_id, amount_grains, memo, lock_descriptor, None)
            .await
    }

    /// Send an exact `amount_grains` note with an optional conditional lock descriptor and an
    /// optional caller-provided 32-byte note secret (e.g., SIP-0002 §3.7 `scruple-ecash-context-v1`).
    pub async fn send_with_lock_and_secret(
        &mut self,
        fed_id: &Hash32,
        amount_grains: u64,
        memo: &str,
        lock_descriptor: Option<LockDescriptor>,
        secret_override: Option<Hash32>,
    ) -> WalletResult<SendResult> {
        self.send_with_lock_secret_and_sync(
            fed_id,
            amount_grains,
            memo,
            lock_descriptor,
            secret_override,
            None,
        )
        .await
    }

    /// Validate upfront fields that must fit inside the resulting `TokenV1` (`scashA...`)
    /// before any network sync, monotonic counter allocation, `PendingSendRecord` write,
    /// STARK proving, or `/v1/swap` commit, returning the resolved `gateway_url` for the token.
    fn validate_send_token_fields(
        &self,
        fed_id: &Hash32,
        amount_grains: u64,
        memo: &str,
    ) -> WalletResult<String> {
        if amount_grains == 0 {
            return Err(WalletError::InvalidArgument(
                "send amount must be >= 1 grain".into(),
            ));
        }
        if memo.len() > MAX_MEMO_LEN {
            return Err(WalletError::InvalidArgument(format!(
                "memo length {} exceeds max {MAX_MEMO_LEN} bytes",
                memo.len()
            )));
        }
        let gateway_url = self
            .federation_rec(fed_id)
            .ok()
            .and_then(|r| r.guardian_urls.first())
            .cloned()
            .unwrap_or_default();
        if gateway_url.len() > MAX_URL_LEN {
            return Err(WalletError::InvalidArgument(format!(
                "gateway_url length {} exceeds max {MAX_URL_LEN} bytes",
                gateway_url.len()
            )));
        }
        Ok(gateway_url)
    }

    async fn send_with_lock_secret_and_sync(
        &mut self,
        fed_id: &Hash32,
        amount_grains: u64,
        memo: &str,
        lock_descriptor: Option<LockDescriptor>,
        secret_override: Option<Hash32>,
        pre_synced: Option<(FederationInfo, VerifiedMerkleRoot)>,
    ) -> WalletResult<SendResult> {
        let gateway_url = self.validate_send_token_fields(fed_id, amount_grains, memo)?;
        // M13 + C9: reconcile stale local note states & sync federation concurrently in 1 RTT!
        let (info, root_resp) = match pre_synced {
            Some(pair) => pair,
            None => self.sync_notes_and_federation(fed_id).await?,
        };
        if let Some(ref desc) = lock_descriptor {
            let tag = desc.tag();
            if !info.supports_lock_tag(tag) {
                return Err(WalletError::Htlc(format!(
                    "federation {} does not advertise support for lock tag 0x{tag:02x} (supported: {:?}); refusing to lock funds",
                    hex::encode(fed_id),
                    info.effective_supported_lock_tags()
                )));
            }
        }
        let swap_fee = info.fees.swap_fee_grains;
        validate_swap_fee(swap_fee)?;
        if amount_grains <= swap_fee {
            return Err(WalletError::InvalidArgument(format!(
                "send amount {amount_grains} grains must exceed swap fee ({swap_fee} grains) so the recipient can claim the token"
            )));
        }
        let needed = amount_grains
            .checked_add(swap_fee)
            .ok_or_else(|| WalletError::InvalidArgument("send amount overflow".into()))?;

        let selected = self.select_unspent_bearer_notes(fed_id, needed, &info)?;
        let in_tree_id = selected[0].tree_id;
        let out_tree_id = info.trees.active_tree_id;
        let total_in: u64 = selected.iter().map(|n| n.amount).sum();
        if swap_fee >= total_in {
            return Err(WalletError::InvalidResponse(format!(
                "swap_fee_grains {swap_fee} >= total input grains {total_in}"
            )));
        }
        let change_grains = total_in - needed;

        let mut input_nullifiers = Vec::with_capacity(selected.len());
        let mut input_note_ids = Vec::with_capacity(selected.len());
        for n in &selected {
            input_nullifiers.push(n.nullifier()?);
            input_note_ids.push(n.id.clone());
        }

        // Build outputs: put sender's HD change note FIRST (index 0, if any) and recipient note
        // next (index 0 if change_grains == 0, index 1 if change_grains > 0) so `recovery_hints`
        // aligns 1-to-1 with `out_commitments` / `leaf_indices` in `write_indexed_hints_in_wtx`!
        let mut out_commitments = Vec::new();
        let mut recovery_hints = Vec::new();
        let mut change_counter = None;

        if change_grains > 0 {
            let cc = self.data.counters.allocate_next(fed_id, out_tree_id)?;
            let derived = self.derive_hd_output(fed_id, out_tree_id, cc, change_grains)?;
            out_commitments.push(derived.commitment);
            recovery_hints.push(derived.recovery_hint);
            change_counter = Some(cc);
        }

        let recip_lock_hash = lock_descriptor
            .as_ref()
            .map(LockDescriptor::lock_hash)
            .unwrap_or(BEARER_LOCK_HASH);

        // Recipient bearer/locked output note: when no caller-provided `secret_override` is given,
        // derive deterministically from `DOMAIN_SEND_SECRET` via `send_counters` and attach an
        // encrypted recovery hint aligned with `recip_cm` so unclaimed outgoing tokens are
        // recoverable from the 24-word BIP-39 mnemonic with zero mint server changes.
        let (recip_secret, recipient_send_counter) = match secret_override {
            Some(s) => (Zeroizing::new(s), None),
            None => {
                let sc = self.data.send_counters.allocate_next(fed_id, out_tree_id)?;
                let secret = derive_send_note_secret(&self.master_seed, fed_id, out_tree_id, sc);
                let recip_hint = encrypt_recovery_hint(&secret, amount_grains, &recip_lock_hash)?;
                recovery_hints.push(recip_hint);
                (secret, Some(sc))
            }
        };
        let recip_note_id = compute_note_id(&recip_secret);
        let recip_cm = compute_commitment(
            fed_id,
            out_tree_id,
            amount_grains,
            &recip_lock_hash,
            &recip_note_id,
        )?;
        out_commitments.push(recip_cm);

        let request_id = random_request_id("swap_send");
        let bind_digest = compute_swap_bind_digest(&request_id, &recovery_hints);

        // C1: WAL persist-before-broadcast — durably persist `PendingSendRecord` & mark inputs
        // `PendingSend` BEFORE proving or calling `client.swap(...)`!
        let pending_rec = PendingSendRecord {
            request_id: request_id.clone(),
            fed_id: *fed_id,
            suite_id: info.suite_id,
            gateway_url,
            in_tree_id,
            out_tree_id,
            input_note_ids: input_note_ids.clone(),
            input_nullifiers,
            change_counter,
            change_amount: change_grains,
            recipient_secret: *recip_secret,
            recipient_amount: amount_grains,
            recipient_lock_desc: lock_descriptor.map(|d| d.to_bytes()),
            out_commitments,
            bind_digest,
            recovery_hints,
            fee_grains: swap_fee,
            memo: memo.to_string(),
            recipient_send_counter,
        };
        self.set_notes_state(
            &input_note_ids,
            WalletNoteState::PendingSend {
                request_id: request_id.clone(),
            },
        );
        self.data
            .pending_sends
            .insert(request_id.clone(), pending_rec);
        self.save()?;

        self.resume_pending_send_with_context(&request_id, Some((info, root_resp)))
            .await
    }

    /// Execute or idempotently resume a write-ahead `PendingSendRecord` by `request_id`, reusing
    /// the exact persisted `request_id`, `recipient_secret`, `change_counter`, `out_commitments`,
    /// `bind_digest`, and `recovery_hints` so a lost HTTP response never strands funds or tokens.
    pub async fn resume_pending_send(&mut self, request_id: &str) -> WalletResult<SendResult> {
        self.resume_pending_send_with_context(request_id, None)
            .await
    }

    async fn resume_pending_send_with_context(
        &mut self,
        request_id: &str,
        pre_synced: Option<(FederationInfo, VerifiedMerkleRoot)>,
    ) -> WalletResult<SendResult> {
        let rec = self
            .data
            .pending_sends
            .get(request_id)
            .cloned()
            .ok_or_else(|| {
                WalletError::InvalidArgument(format!("unknown pending send {request_id}"))
            })?;
        let fed_id = rec.fed_id;
        let (info, synced_root) = match pre_synced {
            Some(pair) => pair,
            None => self.sync_federation_internal(&fed_id, true).await?,
        };

        let selected =
            self.load_notes_by_ids(&rec.input_note_ids, &format!("pending send {request_id}"))?;

        let (input_witnesses, nullifiers, in_lock_hashes, anchor_root) = self
            .prepare_input_witnesses_with_root(
                &fed_id,
                rec.in_tree_id,
                &selected,
                Some(&synced_root),
            )
            .await?;

        let mut out_witnesses = Vec::with_capacity(rec.out_commitments.len());
        let mut change_secret_opt = None;
        if let Some(cc) = rec.change_counter {
            let change_secret = derive_note_secret(&self.master_seed, &fed_id, rec.out_tree_id, cc);
            let change_note_id = compute_note_id(&change_secret);
            out_witnesses.push(OutputNoteWitness {
                out_note_id: change_note_id,
                out_amount: rec.change_amount,
                out_lock_hash: BEARER_LOCK_HASH,
            });
            change_secret_opt = Some(*change_secret);
        }

        let recip_lock_hash = match &rec.recipient_lock_desc {
            Some(bytes) => LockDescriptor::from_bytes(bytes)?.lock_hash(),
            None => BEARER_LOCK_HASH,
        };
        let recip_note_id = compute_note_id(&rec.recipient_secret);
        let recip_output_pos = out_witnesses.len();
        out_witnesses.push(OutputNoteWitness {
            out_note_id: recip_note_id,
            out_amount: rec.recipient_amount,
            out_lock_hash: recip_lock_hash,
        });

        let expected_outputs = rec.out_commitments.len();
        let swap_req = prove_and_build_swap(
            fed_id,
            rec.request_id.clone(),
            rec.in_tree_id,
            rec.out_tree_id,
            anchor_root,
            nullifiers,
            rec.out_commitments.clone(),
            in_lock_hashes,
            rec.fee_grains,
            rec.bind_digest,
            input_witnesses,
            out_witnesses,
            Vec::new(),
            rec.recovery_hints.clone(),
        )
        .await?;

        let client = self.client_for(&fed_id)?;
        let (swap_resp, swap_guardian) = client.swap_with_guardian(&swap_req).await?;
        let swap_known_root = verify_swap_response_and_root(
            &info,
            &swap_resp,
            expected_outputs,
            &rec.request_id,
            rec.out_tree_id,
        )?;

        let recip_leaf = *swap_resp
            .leaf_indices
            .get(recip_output_pos)
            .ok_or_else(|| {
                WalletError::InvalidResponse(format!(
                    "swap response missing recipient leaf_index at position {recip_output_pos}"
                ))
            })?;

        // H8: Unconditionally verify recipient leaf inclusion via 1,024-leaf subtree (even when
        // `change_grains == 0`!) BEFORE marking input notes Spent or deleting `PendingSendRecord`!
        let recip_cm = compute_commitment(
            &fed_id,
            rec.out_tree_id,
            rec.recipient_amount,
            &recip_lock_hash,
            &recip_note_id,
        )?;
        let (_, _, recip_subtree, recip_root_resp) = self
            .fetch_verified_subtree_path_inner(
                &fed_id,
                rec.out_tree_id,
                recip_leaf,
                &recip_cm,
                Some(swap_guardian),
                swap_known_root.as_ref(),
            )
            .await?;

        // Verify optional change leaf inclusion BEFORE mutating any input note state or WAL!
        // Because change & recipient leaves are appended atomically in the same swap, they almost
        // always share the same 1,024-leaf bucket — reuse `recip_subtree` when its bucket height
        // is canonical, falling back to a fresh fetch if extraction fails.
        let verified_change_note =
            if let (Some(cc), Some(change_secret)) = (rec.change_counter, change_secret_opt) {
                let change_leaf = *swap_resp.leaf_indices.first().ok_or_else(|| {
                    WalletError::InvalidResponse("swap response missing change leaf_index".into())
                })?;
                if self
                    .find_note(&fed_id, rec.out_tree_id, change_leaf)
                    .is_none()
                {
                    let change_cm = compute_commitment(
                        &fed_id,
                        rec.out_tree_id,
                        rec.change_amount,
                        &BEARER_LOCK_HASH,
                        &compute_note_id(&change_secret),
                    )?;
                    let reused = (recip_subtree.bucket_height == SUBTREE_BUCKET_HEIGHT
                        && change_leaf / SUBTREE_BUCKET_SIZE == recip_leaf / SUBTREE_BUCKET_SIZE)
                        .then(|| {
                            extract_verified_subtree_path(&recip_subtree, change_leaf, &change_cm)
                                .ok()
                                .map(|p| (p, recip_subtree.anchor_root))
                        })
                        .flatten();
                    let (change_path, change_root) = match reused {
                        Some(pr) => pr,
                        None => {
                            let (p, r, _, _) = self
                                .fetch_verified_subtree_path_inner(
                                    &fed_id,
                                    rec.out_tree_id,
                                    change_leaf,
                                    &change_cm,
                                    Some(swap_guardian),
                                    Some(&recip_root_resp),
                                )
                                .await?;
                            (p, r)
                        }
                    };
                    Some((cc, change_secret, change_leaf, change_path, change_root))
                } else {
                    None
                }
            } else {
                None
            };

        // Build portable `scashA...` token BEFORE mutating any input note state, outbox, or WAL
        // so encoding failures can never drop `PendingSendRecord` or strand the token.
        let has_lock_descriptor = rec.recipient_lock_desc.is_some();
        let token_v1 = TokenV1 {
            version: TOKEN_VERSION_V1,
            suite_id: rec.suite_id,
            fed_id,
            gateway_url: rec.gateway_url,
            memo: rec.memo.clone(),
            notes: vec![CompactNote {
                tree_id: rec.out_tree_id,
                leaf_index: recip_leaf,
                amount: rec.recipient_amount,
                secret: rec.recipient_secret,
                lock_desc: rec.recipient_lock_desc,
            }],
        };
        let token = token_v1.encode_string()?;
        let recip_nullifier =
            compute_nullifier(&fed_id, rec.out_tree_id, &recip_cm, &rec.recipient_secret);
        let sent_id = rec.request_id.clone();

        // All subtree verifications and token encoding succeeded — now atomically mark inputs
        // Spent, record change, persist `SentTokenRecord` into the encrypted outbox, and remove
        // `PendingSendRecord` in a SINGLE `fsync`ed `self.save()?`.
        self.set_notes_state(&rec.input_note_ids, WalletNoteState::Spent);
        if let Some((cc, change_secret, change_leaf, change_path, change_root)) =
            verified_change_note
        {
            let _ = self.insert_unspent_note_if_absent(
                fed_id,
                rec.out_tree_id,
                change_leaf,
                rec.change_amount,
                BEARER_LOCK_HASH,
                change_secret,
                Some(cc),
                change_path,
                change_root,
            );
        }

        let mut existing_terminal_state = None;
        let dup_keys: Vec<String> = self
            .data
            .sent_tokens
            .iter()
            .filter(|(k, st)| {
                k.as_str() != sent_id.as_str()
                    && st.fed_id == fed_id
                    && st.tree_id == rec.out_tree_id
                    && st.leaf_index == recip_leaf
            })
            .map(|(k, st)| {
                if st.state.is_terminal() {
                    existing_terminal_state = Some(st.state);
                }
                k.clone()
            })
            .collect();
        for k in dup_keys {
            self.data.sent_tokens.remove(&k);
        }
        let state = self
            .data
            .sent_tokens
            .get(&sent_id)
            .filter(|st| st.state.is_terminal())
            .map(|st| st.state)
            .or(existing_terminal_state)
            .unwrap_or(SentTokenState::Unclaimed);
        let created_unix = current_unix_secs(swap_resp.epoch_timestamp);
        self.data.sent_tokens.insert(
            sent_id.clone(),
            SentTokenRecord {
                id: sent_id.clone(),
                fed_id,
                tree_id: rec.out_tree_id,
                leaf_index: recip_leaf,
                amount_grains: rec.recipient_amount,
                fee_grains: rec.fee_grains,
                memo: rec.memo,
                token: token.clone(),
                nullifier: recip_nullifier,
                created_unix,
                state,
                send_counter: rec.recipient_send_counter,
                has_lock_descriptor,
            },
        );
        self.data.pending_sends.remove(request_id);
        self.save()?;

        Ok(SendResult {
            sent_id,
            token,
            amount_grains: rec.recipient_amount,
            fee_grains: rec.fee_grains,
            change_grains: rec.change_amount,
            swap: swap_resp,
        })
    }

    // -----------------------------------------------------------------------
    // Outgoing Sent Token Outbox (Inspection, Claim Sync, Self-Reclaim, Dismiss)
    // -----------------------------------------------------------------------

    /// Return persisted outgoing sent token records (optionally filtered to one federation),
    /// sorted newest-first.
    pub fn sent_tokens(&self, fed_id: Option<&Hash32>) -> Vec<SentTokenRecord> {
        let mut out: Vec<SentTokenRecord> = self
            .data
            .sent_tokens
            .values()
            .filter(|r| fed_id.is_none_or(|fid| r.fed_id == *fid))
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.created_unix
                .cmp(&a.created_unix)
                .then_with(|| b.tree_id.cmp(&a.tree_id))
                .then_with(|| b.leaf_index.cmp(&a.leaf_index))
                .then_with(|| b.id.cmp(&a.id))
        });
        out
    }

    /// Quorum-check all `Unclaimed` outgoing sent tokens on `fed_id` via padded `/v1/checkstate`,
    /// transitioning `Spent | Pruned` tokens to `ClaimedByRecipient` (or `ReclaimedBySelf` if
    /// already recorded in `completed_receives`) and saving if any record changed.
    ///
    /// Returns the number of sent token records whose state changed.
    pub async fn sync_sent_token_states(&mut self, fed_id: &Hash32) -> WalletResult<usize> {
        let mut by_tree: BTreeMap<u32, Vec<(String, Hash32)>> = BTreeMap::new();
        for (id, rec) in &self.data.sent_tokens {
            if rec.fed_id == *fed_id && rec.state == SentTokenState::Unclaimed {
                by_tree
                    .entry(rec.tree_id)
                    .or_default()
                    .push((id.clone(), rec.nullifier));
            }
        }
        if by_tree.is_empty() {
            return Ok(0);
        }

        let mut updates: Vec<(String, u32, Hash32, Option<NullifierState>)> = Vec::new();
        for (tree_id, items) in by_tree {
            let nfs: Vec<Hash32> = items.iter().map(|(_, nf)| *nf).collect();
            let states = self.checkstate_quorum_agreed(fed_id, tree_id, &nfs).await?;
            for ((id, nf), st) in items.into_iter().zip(states) {
                updates.push((id, tree_id, nf, st));
            }
        }

        let mut changed = 0usize;
        for (id, tree_id, nf, st) in updates {
            if matches!(st, Some(NullifierState::Spent | NullifierState::Pruned)) {
                let completed_key = compute_completed_receive_key(fed_id, tree_id, &[nf]);
                let new_state = if self.data.completed_receives.contains_key(&completed_key) {
                    SentTokenState::ReclaimedBySelf
                } else {
                    SentTokenState::ClaimedByRecipient
                };
                if let Some(rec) = self.data.sent_tokens.get_mut(&id) {
                    if rec.state == SentTokenState::Unclaimed {
                        rec.state = new_state;
                        changed += 1;
                    }
                }
            }
        }
        if changed > 0 {
            self.save()?;
        }
        Ok(changed)
    }

    /// Reclaim an `Unclaimed` outgoing bearer sent token back into this wallet's spendable
    /// balance via mandatory swap-on-receipt (`self.receive(&token)`).
    ///
    /// - Rejects unknown, locked (P2PK/HTLC), or already-terminal sent tokens cleanly.
    /// - On success, marks the record `SentTokenState::ReclaimedBySelf` and saves.
    /// - If `receive()` fails with HTTP 409/410 (already spent / pruned), quorum-checks the sent
    ///   token's nullifier and, if confirmed `Spent | Pruned`, marks it `ClaimedByRecipient`,
    ///   cleans up any stale `PendingReceiveRecord`, saves, and returns a clear error.
    pub async fn reclaim_sent_token(
        &mut self,
        sent_id: &str,
    ) -> WalletResult<(WalletNote, SwapResponse)> {
        let rec =
            self.data.sent_tokens.get(sent_id).cloned().ok_or_else(|| {
                WalletError::InvalidArgument(format!("unknown sent token {sent_id}"))
            })?;

        match rec.state {
            SentTokenState::Unclaimed => {}
            SentTokenState::ClaimedByRecipient => {
                return Err(WalletError::InvalidArgument(format!(
                    "sent token {sent_id} was already claimed by recipient"
                )));
            }
            SentTokenState::ReclaimedBySelf => {
                return Err(WalletError::InvalidArgument(format!(
                    "sent token {sent_id} was already reclaimed"
                )));
            }
        }

        if rec.has_lock_descriptor {
            return Err(WalletError::InvalidArgument(format!(
                "sent token {sent_id} is lock-protected (P2PK/HTLC) and cannot be reclaimed as a bearer token; use htlc_refund() after locktime"
            )));
        }
        let decoded = TokenV1::decode_string(&rec.token)?;
        if decoded.notes.iter().any(|n| n.lock_desc.is_some()) {
            return Err(WalletError::InvalidArgument(format!(
                "sent token {sent_id} carries a lock descriptor and cannot be reclaimed as a bearer token; use htlc_refund() after locktime"
            )));
        }

        let pending_rx_key = format!(
            "{}:{}:{}",
            hex::encode(rec.fed_id),
            rec.tree_id,
            hex::encode(rec.nullifier)
        );
        let had_pending_rx = self.data.pending_receives.contains_key(&pending_rx_key);

        match self.receive(&rec.token).await {
            Ok((note, swap)) => {
                let mut needs_save = false;
                if let Some(entry) = self.data.sent_tokens.get_mut(sent_id) {
                    if entry.state != SentTokenState::ReclaimedBySelf {
                        entry.state = SentTokenState::ReclaimedBySelf;
                        needs_save = true;
                    }
                }
                if needs_save {
                    self.save()?;
                }
                Ok((note, swap))
            }
            Err(
                err @ WalletError::Api {
                    status: 409 | 410, ..
                },
            ) => {
                if !had_pending_rx {
                    self.data.pending_receives.remove(&pending_rx_key);
                }
                if let Ok(states) = self
                    .checkstate_quorum_agreed(&rec.fed_id, rec.tree_id, &[rec.nullifier])
                    .await
                {
                    if matches!(
                        states.first().copied().flatten(),
                        Some(NullifierState::Spent | NullifierState::Pruned)
                    ) {
                        self.data.pending_receives.remove(&pending_rx_key);
                        if let Some(entry) = self.data.sent_tokens.get_mut(sent_id) {
                            entry.state = SentTokenState::ClaimedByRecipient;
                        }
                        self.save()?;
                        return Err(WalletError::InvalidArgument(format!(
                            "sent token {sent_id} was already claimed by recipient"
                        )));
                    }
                }
                if !had_pending_rx {
                    let _ = self.save();
                }
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Remove a terminal (`ClaimedByRecipient` or `ReclaimedBySelf`) sent token record from the
    /// local outbox. Refuses to delete `Unclaimed` records so active bearer tokens cannot be
    /// accidentally lost.
    ///
    /// Returns `Ok(true)` if removed, `Ok(false)` if `sent_id` does not exist, or
    /// `Err(WalletError::InvalidArgument(_))` if the token is still `Unclaimed`.
    pub fn dismiss_sent_token(&mut self, sent_id: &str) -> WalletResult<bool> {
        let Some(rec) = self.data.sent_tokens.get(sent_id) else {
            return Ok(false);
        };
        if !rec.state.is_terminal() {
            return Err(WalletError::InvalidArgument(format!(
                "cannot dismiss unclaimed sent token {sent_id}; reclaim it or wait until it is claimed"
            )));
        }
        self.data.sent_tokens.remove(sent_id);
        self.save()?;
        Ok(true)
    }

    // -----------------------------------------------------------------------
    // Receiving (MANDATORY Swap-on-Receipt per SIP-0002 §3.6 & §4!)
    // -----------------------------------------------------------------------

    /// Receive a portable `scashA...` bearer (or P2PK-locked) token via **mandatory swap-on-receipt**.
    /// Rejects unknown federations (never silently auto-joins) and rejects HTLC-locked notes
    /// (requiring explicit `htlc_claim()` or `htlc_refund()`).
    pub async fn receive(&mut self, token_str: &str) -> WalletResult<(WalletNote, SwapResponse)> {
        self.receive_with_htlc_options(token_str, ReceiveMode::Plain)
            .await
    }

    /// Receive an HTLC-locked `scashA...` token by supplying the 32-byte `preimage` and signing
    /// with this wallet's SQIsign Level 1 keypair. Enforces all C8 preimage-reveal safety gates
    /// before revealing `preimage` to any guardian.
    pub async fn htlc_claim(
        &mut self,
        token_str: &str,
        preimage: Hash32,
    ) -> WalletResult<(WalletNote, SwapResponse)> {
        self.receive_with_htlc_options(token_str, ReceiveMode::HtlcClaim(preimage))
            .await
    }

    /// Reclaim an expired HTLC (or P2PK) `scashA...` token via the refund path once
    /// attested `epoch_timestamp >= locktime`.
    pub async fn htlc_refund(
        &mut self,
        token_str: &str,
    ) -> WalletResult<(WalletNote, SwapResponse)> {
        self.receive_with_htlc_options(token_str, ReceiveMode::Refund)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    fn allocate_and_persist_pending_receive(
        &mut self,
        fed_id: &Hash32,
        out_tree_id: u32,
        nf0: &Hash32,
        pending_rx_key: &str,
        token_str: &str,
        fee_grains: u64,
        out_amount: u64,
        mode: &PendingReceiveMode,
    ) -> WalletResult<(u32, String)> {
        let counter = self.data.counters.allocate_next(fed_id, out_tree_id)?;
        let request_id =
            derive_receive_request_id(&self.master_seed, fed_id, out_tree_id, counter, nf0);
        let derived = self.derive_hd_output(fed_id, out_tree_id, counter, out_amount)?;
        let recovery_hints = vec![derived.recovery_hint];
        let bind_digest = compute_swap_bind_digest(&request_id, &recovery_hints);
        self.data.pending_receives.insert(
            pending_rx_key.to_string(),
            PendingReceiveRecord {
                out_tree_id,
                hd_counter: counter,
                request_id: request_id.clone(),
                token_str: token_str.to_string(),
                fee_grains,
                out_amount,
                out_commitments: vec![derived.commitment],
                bind_digest: Some(bind_digest),
                recovery_hints,
                mode: mode.clone(),
            },
        );
        self.save()?;
        Ok((counter, request_id))
    }

    async fn receive_with_htlc_options(
        &mut self,
        token_str: &str,
        mode: ReceiveMode,
    ) -> WalletResult<(WalletNote, SwapResponse)> {
        let token = TokenV1::decode_string(token_str)?;
        if token.suite_id != SUITE_PQ_STARK_BLAKE3 {
            return Err(WalletError::InvalidArgument(format!(
                "unsupported token suite_id 0x{:02x}",
                token.suite_id
            )));
        }
        if token.notes.is_empty() || token.notes.len() > MAX_SWAP_INPUTS {
            return Err(WalletError::InvalidArgument(format!(
                "token note count {} outside supported 1..={MAX_SWAP_INPUTS}",
                token.notes.len()
            )));
        }

        // C8: NEVER silently auto-join an unknown federation from untrusted `token.gateway_url`!
        let fed_id = token.fed_id;
        let fed_key = hex::encode(fed_id);
        if !self.data.federations.contains_key(&fed_key) {
            return Err(WalletError::UnknownFederation(fed_key));
        }

        // Pre-validate and parse lock descriptors ONCE before network/proving/counter allocation (C8):
        // - Plain `receive()` MUST reject HTLC-locked notes.
        // - `htlc_claim()` MUST require `token.notes.len() == 1`, valid HTLC lock, matching
        //   preimage/digest, matching `receiver_pk`, sufficient amount + matching `fed_id` against
        //   any stored `HtlcSecretRecord`, non-expired attested locktime, and quorum UNSPENT!
        let mut parsed_locks: Vec<(usize, LockDescriptor)> = Vec::new();
        let mut note_lock_hashes: Vec<Hash32> = Vec::with_capacity(token.notes.len());
        for (idx, cn) in token.notes.iter().enumerate() {
            let lock_hash = match &cn.lock_desc {
                Some(raw) => {
                    let desc = LockDescriptor::from_bytes(raw)?;
                    if matches!(mode, ReceiveMode::Plain) && extract_htlc_lock(&desc).is_some() {
                        return Err(WalletError::Htlc(
                            "HTLC-locked notes cannot be claimed via plain receive(); use htlc_claim() or htlc_refund()"
                                .into(),
                        ));
                    }
                    let lh = desc.lock_hash();
                    parsed_locks.push((idx, desc));
                    lh
                }
                None => BEARER_LOCK_HASH,
            };
            note_lock_hashes.push(lock_hash);
        }

        let claimed_htlc = if let ReceiveMode::HtlcClaim(preimage) = mode {
            // C8 Gate 1: Prevent bundling an underpaid HTLC with decoy notes to leak preimage!
            if token.notes.len() != 1 {
                return Err(WalletError::Htlc(format!(
                    "HTLC claim requires exactly 1 note in token, got {}",
                    token.notes.len()
                )));
            }
            let htlc = match parsed_locks.first() {
                Some((0, desc)) => extract_htlc_lock(desc),
                _ => None,
            }
            .ok_or_else(|| WalletError::Htlc("htlc_claim requires an HTLC-locked note".into()))?;
            if htlc.kind.compute_digest(&preimage) != htlc.htlc_digest {
                return Err(WalletError::Htlc(
                    "supplied preimage does not match HTLC digest".into(),
                ));
            }
            // C8 Gate 2: Match stored `HtlcSecretRecord` amount & federation binding if present!
            if let Some(secret_rec) = self.data.htlc_secrets.get(&hex::encode(htlc.htlc_digest)) {
                if token.notes[0].amount < secret_rec.amount_grains {
                    return Err(WalletError::Htlc(format!(
                        "refusing to reveal HTLC preimage: note amount {} < expected invoice amount {}",
                        token.notes[0].amount, secret_rec.amount_grains
                    )));
                }
                if let Some(ref expected_fed) = secret_rec.fed_id {
                    if *expected_fed != fed_key {
                        return Err(WalletError::Htlc(format!(
                            "refusing to reveal HTLC preimage: token federation {fed_key} does not match invoice federation {expected_fed}"
                        )));
                    }
                }
            }
            // C8 Gate 3: Verify receiver_pk matches this wallet's SQIsign pubkey!
            if htlc.receiver_pk != self.sqisign_pubkey() {
                return Err(WalletError::Htlc(
                    "refusing to reveal HTLC preimage: HTLC receiver_pk does not match this wallet's SQIsign pubkey"
                        .into(),
                ));
            }
            Some(htlc)
        } else {
            None
        };

        let in_tree_id = token.notes[0].tree_id;
        if token.notes.iter().any(|n| n.tree_id != in_tree_id) {
            return Err(WalletError::InvalidArgument(
                "all notes in a single swap-on-receipt token must share one tree_id".into(),
            ));
        }

        // Fast-path idempotent replay check: if this wallet already completed receiving this exact
        // token (same federation, tree, and input nullifier set), return the existing note & cached
        // SwapResponse without allocating an HD counter, deriving SQIsign keys, proving a STARK,
        // or hitting a 409 conflict.
        let mut pre_nullifiers = Vec::with_capacity(token.notes.len());
        for (cn, &lock_hash) in token.notes.iter().zip(&note_lock_hashes) {
            let note_id = compute_note_id(&cn.secret);
            let cm = compute_commitment(&fed_id, in_tree_id, cn.amount, &lock_hash, &note_id)?;
            pre_nullifiers.push(compute_nullifier(&fed_id, in_tree_id, &cm, &cn.secret));
        }
        let pending_rx_key = format!("{fed_key}:{in_tree_id}:{}", hex::encode(pre_nullifiers[0]));
        let completed_rx_key = compute_completed_receive_key(&fed_id, in_tree_id, &pre_nullifiers);
        if matches!(mode, ReceiveMode::Plain)
            && !self.data.pending_receives.contains_key(&pending_rx_key)
        {
            if let Some(done) = self.data.completed_receives.get(&completed_rx_key) {
                if let Some(existing_note) = self.data.notes.iter().find(|n| n.id == done.note_id) {
                    return Ok((existing_note.clone(), done.swap_response.clone()));
                }
            }
        }

        let cached_info = self.federation_info(&fed_id)?;
        let (info, synced_root, prefetched_subtrees) =
            if matches!(mode, ReceiveMode::Plain) && cached_info.epoch_id > 0 {
                // Overlap `/v1/info`, `/v1/merkle/root`, and input 1,024-leaf privacy subtree
                // bucket fetch(es) concurrently in 1 WAN RTT!
                let client = self.client_for(&fed_id)?;
                let mut unique_buckets = Vec::new();
                for cn in &token.notes {
                    let b = cn.leaf_index / SUBTREE_BUCKET_SIZE;
                    if !unique_buckets.contains(&b) {
                        unique_buckets.push(b);
                    }
                }
                let subtree_fut = async {
                    let mut map = BTreeMap::new();
                    if unique_buckets.len() == 1 {
                        let b = unique_buckets[0];
                        if let Ok(sub) = client.merkle_subtree(in_tree_id, b).await {
                            map.insert(b, sub);
                        }
                    } else {
                        let mut set = tokio::task::JoinSet::new();
                        for b in unique_buckets {
                            let c = client.clone();
                            set.spawn(async move { (b, c.merkle_subtree(in_tree_id, b).await) });
                        }
                        while let Some(joined) = set.join_next().await {
                            if let Ok((b, Ok(sub))) = joined {
                                map.insert(b, sub);
                            }
                        }
                    }
                    map
                };
                let (info_res, spec_root_res, prefetched) = tokio::join!(
                    self.fetch_quorum_verified_info(&client, Some(&fed_id)),
                    fetch_attested_latest_root_with_client(&client, &cached_info),
                    subtree_fut,
                );
                let mut info = info_res?;
                let root_resp = if info.trees.active_tree_id == cached_info.trees.active_tree_id {
                    let spec_root = spec_root_res?;
                    reverify_root_if_guardians_changed(&info, &cached_info, spec_root)?
                } else {
                    fetch_attested_latest_root_with_client(&client, &info).await?
                };
                if self.apply_synced_federation(&fed_id, &mut info, &root_resp)? {
                    self.save()?;
                }
                (info, root_resp, Some(prefetched))
            } else {
                let (info, root_resp) = self.sync_federation_internal(&fed_id, true).await?;
                (info, root_resp, None)
            };
        let attested_epoch_ts = self.attested_epoch_timestamp(&fed_id)?;

        if let Some(htlc) = claimed_htlc {
            // C8 Gate 4 + C9: Require `htlc.locktime == 0 || attested_epoch_ts < htlc.locktime`!
            if htlc.locktime != 0 && attested_epoch_ts >= htlc.locktime {
                return Err(WalletError::Htlc(format!(
                    "refusing to reveal HTLC preimage: locktime {} already expired at attested epoch_timestamp {attested_epoch_ts}",
                    htlc.locktime
                )));
            }
            // C8 Gate 5 + H9: Require quorum-verified `/v1/checkstate == UNSPENT` BEFORE revealing preimage!
            let states = self
                .checkstate_private(&fed_id, in_tree_id, &pre_nullifiers[..1])
                .await?;
            if states.first().copied() != Some(NullifierState::Unspent) {
                return Err(WalletError::Htlc(
                    "refusing to reveal HTLC preimage: note is not UNSPENT across guardian quorum"
                        .into(),
                ));
            }
        } else if matches!(mode, ReceiveMode::Refund) {
            let my_pk = self.sqisign_pubkey();
            for (_, desc) in &parsed_locks {
                let Some(htlc) = extract_htlc_lock(desc) else {
                    continue;
                };
                if htlc.refund_pk != my_pk {
                    return Err(WalletError::Htlc(
                        "HTLC refund_pk does not match this wallet's SQIsign pubkey".into(),
                    ));
                }
                if htlc.locktime == 0 || attested_epoch_ts < htlc.locktime {
                    return Err(WalletError::Htlc(format!(
                        "HTLC locktime {} not yet reached at attested epoch_timestamp {attested_epoch_ts}",
                        htlc.locktime
                    )));
                }
            }
        }

        let total_in: u64 = token
            .notes
            .iter()
            .try_fold(0u64, |acc, n| acc.checked_add(n.amount))
            .ok_or_else(|| WalletError::InvalidArgument("token amount overflow".into()))?;
        let swap_fee = info.fees.swap_fee_grains;
        validate_swap_fee(swap_fee)?;
        if total_in <= swap_fee {
            return Err(WalletError::InvalidArgument(format!(
                "token amount {total_in} grains is not enough to cover swap fee ({swap_fee} grains)"
            )));
        }
        let out_amount = total_in - swap_fee;
        self.enforce_soft_cap(&fed_id, out_amount)?;

        // M6: Fetch 1,024-leaf privacy subtree bucket(s) against a single attested `anchor_root`
        // with bounded retries (up to 4 attempts) on concurrent-append root shifts (and cache hits).
        let input_specs: Vec<InputNoteSpec> = token
            .notes
            .iter()
            .zip(&note_lock_hashes)
            .map(|(cn, &lock_hash)| InputNoteSpec {
                leaf_index: cn.leaf_index,
                amount: cn.amount,
                secret: cn.secret,
                lock_hash,
            })
            .collect();
        let (input_witnesses, nullifiers, in_lock_hashes, anchor_root) = self
            .prepare_input_witnesses_for_specs_with_context(
                &fed_id,
                in_tree_id,
                &input_specs,
                Some(&synced_root),
                prefetched_subtrees.as_ref(),
            )
            .await?;

        // Only initialize/access the SQIsign signing key when an input actually carries a lock.
        let my_sk_opt = if !parsed_locks.is_empty() {
            Some(self.sqisign_keypair_ref().1.clone())
        } else {
            None
        };

        // Reuse persisted `(out_tree_id, hd_counter, request_id, fee_grains, out_amount, ...)` if
        // retrying a previously interrupted swap-on-receipt, guaranteeing bit-for-bit idempotency
        // even if federation fees change between attempts (#5)!
        let persisted_mode = match mode {
            ReceiveMode::Plain => PendingReceiveMode::Plain,
            ReceiveMode::HtlcClaim(preimage) => PendingReceiveMode::HtlcClaim { preimage },
            ReceiveMode::Refund => PendingReceiveMode::Refund,
        };
        let (
            mut out_tree_id,
            mut rx_counter,
            mut request_id,
            mut effective_swap_fee,
            mut effective_out_amount,
        ) = if let Some(prev) = self.data.pending_receives.get(&pending_rx_key).cloned() {
            let (fee_u, out_u) = if prev.out_amount > 0 {
                (prev.fee_grains, prev.out_amount)
            } else {
                (swap_fee, out_amount)
            };
            (
                prev.out_tree_id,
                prev.hd_counter,
                prev.request_id,
                fee_u,
                out_u,
            )
        } else {
            let out_tid = info.trees.active_tree_id;
            let (counter, req_id) = self.allocate_and_persist_pending_receive(
                &fed_id,
                out_tid,
                &nullifiers[0],
                &pending_rx_key,
                token_str,
                swap_fee,
                out_amount,
                &persisted_mode,
            )?;
            (out_tid, counter, req_id, swap_fee, out_amount)
        };

        let client = self.client_for(&fed_id)?;
        let refund_path = matches!(mode, ReceiveMode::Refund);
        let htlc_preimage = match mode {
            ReceiveMode::HtlcClaim(pre) => Some(pre),
            _ => None,
        };

        let attempt_swap = async |master_seed: &[u8; 64],
                                  out_tid: u32,
                                  counter: u32,
                                  req_id: &str,
                                  fee_used: u64,
                                  out_amt: u64|
               -> WalletResult<(SwapResponse, usize, Hash32, Hash32)> {
            let derived = derive_hd_output(master_seed, &fed_id, out_tid, counter, out_amt)?;
            let recovery_hints = vec![derived.recovery_hint];
            let bind_digest = compute_swap_bind_digest(req_id, &recovery_hints);
            let out_commitments = vec![derived.commitment];

            let mut lock_witnesses = Vec::new();
            if let Some(ref my_sk) = my_sk_opt {
                let spend_digest = compute_spend_digest(
                    &fed_id,
                    in_tree_id,
                    out_tid,
                    &nullifiers,
                    &out_commitments,
                    0,
                    fee_used,
                    &bind_digest,
                )?;
                for (input_index, desc) in &parsed_locks {
                    let sig = sign_message(my_sk, &spend_digest)?;
                    let witness = build_lock_witness(desc, sig, refund_path, htlc_preimage)?;
                    lock_witnesses.push(LockAuthorization {
                        input_index: *input_index,
                        descriptor: desc.clone(),
                        witness,
                    });
                }
            }

            let swap_req = prove_and_build_swap(
                fed_id,
                req_id.to_string(),
                in_tree_id,
                out_tid,
                anchor_root,
                nullifiers.clone(),
                out_commitments,
                in_lock_hashes.clone(),
                fee_used,
                bind_digest,
                input_witnesses.clone(),
                vec![OutputNoteWitness {
                    out_note_id: derived.note_id,
                    out_amount: out_amt,
                    out_lock_hash: BEARER_LOCK_HASH,
                }],
                lock_witnesses,
                recovery_hints,
            )
            .await?;
            let (swap_resp, swap_guardian) = client.swap_with_guardian(&swap_req).await?;
            Ok((
                swap_resp,
                swap_guardian,
                *derived.secret,
                derived.commitment,
            ))
        };

        let (swap_resp, swap_guardian, rx_secret, rx_cm) = match attempt_swap(
            &self.master_seed,
            out_tree_id,
            rx_counter,
            &request_id,
            effective_swap_fee,
            effective_out_amount,
        )
        .await
        {
            Ok(v) => v,
            Err(err)
                if out_tree_id != info.trees.active_tree_id && is_tree_rotation_rejection(&err) =>
            {
                // H6: Original receive did not commit before tree rotation — re-allocate on
                // new `active_tree_id`, persist updated PendingReceiveRecord, and retry cleanly!
                out_tree_id = info.trees.active_tree_id;
                effective_swap_fee = swap_fee;
                effective_out_amount = out_amount;
                let (counter, req_id) = self.allocate_and_persist_pending_receive(
                    &fed_id,
                    out_tree_id,
                    &nullifiers[0],
                    &pending_rx_key,
                    token_str,
                    effective_swap_fee,
                    effective_out_amount,
                    &persisted_mode,
                )?;
                rx_counter = counter;
                request_id = req_id;
                attempt_swap(
                    &self.master_seed,
                    out_tree_id,
                    rx_counter,
                    &request_id,
                    effective_swap_fee,
                    effective_out_amount,
                )
                .await?
            }
            Err(err) => return Err(err),
        };

        let swap_known_root =
            verify_swap_response_and_root(&info, &swap_resp, 1, &request_id, out_tree_id)?;
        let new_leaf_index = *swap_resp.leaf_indices.first().ok_or_else(|| {
            WalletError::InvalidResponse("swap response missing leaf_index".into())
        })?;
        let (rx_path, rx_root, _, _) = self
            .fetch_verified_subtree_path_inner(
                &fed_id,
                out_tree_id,
                new_leaf_index,
                &rx_cm,
                Some(swap_guardian),
                swap_known_root.as_ref(),
            )
            .await?;

        self.data.pending_receives.remove(&pending_rx_key);
        let (note, _) = self.insert_unspent_note_if_absent(
            fed_id,
            out_tree_id,
            new_leaf_index,
            effective_out_amount,
            BEARER_LOCK_HASH,
            rx_secret,
            Some(rx_counter),
            rx_path,
            rx_root,
        );
        if matches!(mode, ReceiveMode::Plain) {
            self.record_completed_plain_receive(
                completed_rx_key,
                note.id.clone(),
                swap_resp.clone(),
            );
        }
        for sent in self.data.sent_tokens.values_mut() {
            if sent.fed_id == fed_id
                && sent.tree_id == in_tree_id
                && sent.state == SentTokenState::Unclaimed
                && nullifiers.contains(&sent.nullifier)
            {
                sent.state = SentTokenState::ReclaimedBySelf;
            }
        }
        self.save()?;

        Ok((note, swap_resp))
    }

    fn record_completed_plain_receive(
        &mut self,
        completed_rx_key: String,
        note_id: String,
        swap_response: SwapResponse,
    ) {
        const MAX_COMPLETED_RECEIVES: usize = 64;
        let recorded_seq = self.data.next_local_seq;
        self.data.next_local_seq = self.data.next_local_seq.saturating_add(1);
        self.data.completed_receives.insert(
            completed_rx_key,
            CompletedReceiveRecord {
                note_id,
                swap_response,
                recorded_seq,
            },
        );
        evict_oldest_if_over(
            &mut self.data.completed_receives,
            MAX_COMPLETED_RECEIVES,
            |v| v.recorded_seq,
        );
    }

    // -----------------------------------------------------------------------
    // SIP-0002 §3.6 Prepared Receive Secrets (Seedless Bearer Receive, Issue #24)
    // -----------------------------------------------------------------------

    /// Prepare a bounded, refillable pool of one-way deterministic receive secrets (`1..=32`) for
    /// `fed_id`'s current `active_tree_id` so a locked runtime can receive plain bearer `scashA...`
    /// tokens without unlocking the wallet seed.
    ///
    /// Works identically for primary 24-word mnemonic wallets and SIP-0003 sub-seed wallets.
    /// Existing unused reserved counters in `WalletData::reserved_receive_counters` are reused
    /// before allocating any new counters, preventing `/v1/restore` gap explosions across repeated
    /// unlock/lock cycles.
    pub fn prepare_receive_secrets(
        &mut self,
        fed_id: &Hash32,
        target_count: u32,
    ) -> WalletResult<PreparedReceiveBundle> {
        let target = target_count as usize;
        if target == 0 || target > MAX_PREPARED_RECEIVE_SECRETS {
            return Err(WalletError::InvalidArgument(format!(
                "target_count must be in 1..={MAX_PREPARED_RECEIVE_SECRETS}, got {target_count}"
            )));
        }

        let rec = self.federation_rec(fed_id)?;
        let active_tree_id = rec.info.trees.active_tree_id;
        let used_note_counters: BTreeSet<u32> = self
            .data
            .notes
            .iter()
            .filter(|n| n.fed_id == *fed_id && n.tree_id == active_tree_id)
            .filter_map(|n| n.hd_counter)
            .collect();

        let rkey = WalletData::reserved_receive_key(fed_id, active_tree_id);
        let mut reserved = self
            .data
            .reserved_receive_counters
            .get(&rkey)
            .cloned()
            .unwrap_or_default();
        let before_len = reserved.len();
        reserved.retain(|c| !used_note_counters.contains(c));
        reserved.sort_unstable();
        reserved.dedup();
        let mut dirty = reserved.len() != before_len;

        while reserved.len() < target {
            let next_c = self.data.counters.allocate_next(fed_id, active_tree_id)?;
            if !used_note_counters.contains(&next_c) && !reserved.contains(&next_c) {
                reserved.push(next_c);
                dirty = true;
            }
        }

        if dirty {
            self.data
                .reserved_receive_counters
                .insert(rkey, reserved.clone());
            self.save()?;
        }

        let secrets: Vec<PreparedReceiveSecret> = reserved
            .iter()
            .take(target)
            .map(|&counter| PreparedReceiveSecret {
                fed_id: *fed_id,
                tree_id: active_tree_id,
                counter,
                secret: derive_note_secret(&self.master_seed, fed_id, active_tree_id, counter),
            })
            .collect();

        let rec = self.federation_rec(fed_id)?;
        let snapshot = PreparedFederationSnapshot {
            info: rec.info.clone(),
            guardian_urls: rec.guardian_urls.clone(),
            last_attested_epoch_id: rec.last_attested_epoch_id,
            last_attested_epoch_timestamp: rec.last_attested_epoch_timestamp,
            soft_balance_cap_grains: rec.soft_balance_cap_grains,
            current_unspent_grains: self.balance_for_federation(fed_id),
            cached_subtrees: rec.cached_subtrees.clone(),
        };

        Ok(PreparedReceiveBundle {
            version: 1,
            network: self.data.network,
            federation: snapshot,
            secrets,
        })
    }

    /// Cryptographically verify and import a [`PreparedReceiveReceipt`] produced while the wallet
    /// was locked.
    ///
    /// Verifies:
    /// 1. `fed_id` is joined, note is unconditional bearer `Unspent`, `hd_counter == Some(counter)`,
    ///    and `1..=MAX_SWAP_INPUTS` `input_nullifiers` are present.
    /// 2. `receipt.note.secret == derive_note_secret(master_seed, fed_id, tree_id, counter)`.
    /// 3. `receipt.swap_response.request_id` matches the deterministic request ID re-derived from
    ///    `(expected_secret, receipt.input_nullifiers[0])`, and `receipt.swap_response` carries
    ///    valid `$M$-of-$N$` ML-DSA-65 guardian signatures.
    /// 4. Note commitment and `cached_path` verify against an ML-DSA-65 attested root.
    ///
    /// Advances `counters` monotonically to `>= counter + 1`, retires `counter` from
    /// `reserved_receive_counters`, deduplicates idempotently, advances attested epoch floors
    /// monotonically, and persists atomically.
    ///
    /// **Outbox reconciliation security (SIP-0002 §3.6):** Because guardian ML-DSA-65 attestations
    /// do not cover `request_id` or `input_nullifiers`, this method NEVER transitions local
    /// `Unclaimed` outbox entries (`sent_tokens`) to `ReclaimedBySelf` from unauthenticated receipt
    /// metadata alone. In the common case where no local `Unclaimed` outbox entry matches
    /// `receipt.input_nullifiers`, zero network calls are made. When an `Unclaimed` outbox entry
    /// matches, quorum-agreed padded `/v1/checkstate` is queried and the entry transitions to
    /// `ReclaimedBySelf` ONLY if `>= M` distinct guardians confirm `Spent | Pruned`; if quorum
    /// reports `Unspent` (or if offline), the outbox entry is left `Unclaimed` while the
    /// ML-DSA-65-verified received note is still credited.
    ///
    /// Returns `(note, inserted)` where `inserted` is `false` when already imported.
    pub async fn import_prepared_receive(
        &mut self,
        receipt: &PreparedReceiveReceipt,
    ) -> WalletResult<(WalletNote, bool)> {
        let fed_id = receipt.note.fed_id;
        let tree_id = receipt.note.tree_id;
        let counter = receipt.counter;

        let info = self.federation_info(&fed_id)?;
        if receipt.note.hd_counter != Some(counter) {
            return Err(WalletError::InvalidArgument(
                "prepared receive receipt hd_counter does not match counter".into(),
            ));
        }
        if receipt.note.lock_hash != BEARER_LOCK_HASH || receipt.note.lock_desc.is_some() {
            return Err(WalletError::InvalidArgument(
                "prepared receive receipt must be an unconditional bearer note".into(),
            ));
        }
        if receipt.note.state != WalletNoteState::Unspent {
            return Err(WalletError::InvalidArgument(
                "prepared receive receipt note must be Unspent".into(),
            ));
        }
        if receipt.input_nullifiers.is_empty() || receipt.input_nullifiers.len() > MAX_SWAP_INPUTS {
            return Err(WalletError::InvalidArgument(format!(
                "prepared receive receipt input_nullifiers count {} outside supported 1..={MAX_SWAP_INPUTS}",
                receipt.input_nullifiers.len()
            )));
        }
        if receipt.swap_response.out_tree_id != tree_id
            || !receipt
                .swap_response
                .leaf_indices
                .contains(&receipt.note.leaf_index)
        {
            return Err(WalletError::InvalidArgument(
                "prepared receive receipt swap_response does not match note tree_id/leaf_index"
                    .into(),
            ));
        }

        // Re-derive deterministic secret locally and reject any mismatch (never echoing secret).
        let expected_secret = derive_note_secret(&self.master_seed, &fed_id, tree_id, counter);
        if receipt.note.secret != *expected_secret {
            return Err(WalletError::InvalidArgument(
                "prepared receive receipt secret does not match this wallet's HD derivation".into(),
            ));
        }

        // Re-derive deterministic request_id from (expected_secret, input_nullifiers[0]) and
        // verify commitment bounds, M-of-N ML-DSA-65 attestation, and Merkle inclusion path.
        let expected_request_id =
            derive_receive_request_id_from_secret(&expected_secret, &receipt.input_nullifiers[0]);
        let cm = receipt.note.commitment()?;
        let path = receipt.note.cached_path.as_ref().ok_or_else(|| {
            WalletError::InvalidSubtree(
                "prepared receive receipt is missing cached Merkle path".into(),
            )
        })?;
        let anchor_root = receipt.note.cached_anchor_root.ok_or_else(|| {
            WalletError::InvalidSubtree(
                "prepared receive receipt is missing cached_anchor_root".into(),
            )
        })?;
        let (verified_epoch_id, verified_epoch_ts) = match verify_swap_response(
            &info,
            &receipt.swap_response,
            receipt.swap_response.leaf_indices.len(),
            &expected_request_id,
            tree_id,
        ) {
            Ok(()) => {
                let mut eid = receipt.swap_response.epoch_id;
                let mut ets = receipt.swap_response.epoch_timestamp;
                if anchor_root != receipt.swap_response.new_root {
                    let attested = receipt.attested_root.as_ref().ok_or_else(|| {
                        WalletError::InvalidAttestation(
                            "prepared receive receipt cached_anchor_root differs from swap_response.new_root without an ML-DSA-65 attested_root".into(),
                        )
                    })?;
                    let verified_root =
                        verify_merkle_root_checked(&info, attested.clone(), Some(tree_id))?;
                    if verified_root.anchor_root != anchor_root {
                        return Err(WalletError::InvalidSubtree(
                            "prepared receive receipt attested_root does not match cached_anchor_root"
                                .into(),
                        ));
                    }
                    eid = eid.max(verified_root.epoch_id);
                    ets = ets.max(verified_root.epoch_timestamp);
                }
                (eid, ets)
            }
            Err(WalletError::InvalidAttestation(orig_msg)) => {
                // Restore-recovered receipt (e.g., server idempotency cache evicted after crash):
                // `swap_response` carries the later attested root snapshot where
                // `attested_root.leaf_count > note.leaf_index + 1`, so `verify_swap_response`'s
                // `leaf_count = leaf_index + 1` assumption does not match the signed epoch digest.
                // Accept ONLY when `swap_response` matches an ML-DSA-65 quorum-verified
                // `attested_root` on `tree_id` covering `note.leaf_index` and `anchor_root`.
                let attested = receipt
                    .attested_root
                    .as_ref()
                    .ok_or_else(|| WalletError::InvalidAttestation(orig_msg.clone()))?;
                let matches_attested = attested.tree_id == tree_id
                    && attested.leaf_count > receipt.note.leaf_index
                    && attested.anchor_root == anchor_root
                    && attested.anchor_root == receipt.swap_response.new_root
                    && attested.epoch_id == receipt.swap_response.epoch_id
                    && attested.epoch_timestamp == receipt.swap_response.epoch_timestamp
                    && attested.guardian_sigs == receipt.swap_response.guardian_sigs;
                if !matches_attested {
                    return Err(WalletError::InvalidAttestation(orig_msg));
                }
                let verified_root =
                    verify_merkle_root_checked(&info, attested.clone(), Some(tree_id))?;
                (verified_root.epoch_id, verified_root.epoch_timestamp)
            }
            Err(other) => return Err(other),
        };
        let path_arr = path.as_array()?;
        if !verify_merkle_path(&cm, receipt.note.leaf_index, &path_arr, &anchor_root) {
            return Err(WalletError::InvalidSubtree(
                "prepared receive receipt Merkle path failed verification".into(),
            ));
        }

        // Advance monotonic counter and retire counter from reservation pool.
        let min_next = counter.checked_add(1).ok_or(CoreError::CounterExhausted)?;
        self.data
            .counters
            .advance_to_at_least(&fed_id, tree_id, min_next);
        let rkey = WalletData::reserved_receive_key(&fed_id, tree_id);
        if let Some(list) = self.data.reserved_receive_counters.get_mut(&rkey) {
            list.retain(|&c| c != counter);
            if list.is_empty() {
                self.data.reserved_receive_counters.remove(&rkey);
            }
        }

        let (note, inserted) = self.insert_unspent_note_if_absent(
            fed_id,
            tree_id,
            receipt.note.leaf_index,
            receipt.note.amount,
            BEARER_LOCK_HASH,
            receipt.note.secret,
            Some(counter),
            path.clone(),
            anchor_root,
        );

        // Advance attested epoch floors STRICTLY from ML-DSA-65 verified responses (never from
        // unattested JSON fields on the receipt).
        {
            let rec = self.federation_rec_mut(&fed_id)?;
            rec.last_attested_epoch_id = rec.last_attested_epoch_id.max(verified_epoch_id);
            rec.last_attested_epoch_timestamp =
                rec.last_attested_epoch_timestamp.max(verified_epoch_ts);
        }

        // NEVER mutate local `sent_tokens` (or poison `completed_receives`) from unauthenticated
        // `receipt.input_nullifiers` offline! Only query padded quorum `/v1/checkstate` when a
        // local `Unclaimed` outbox entry actually matches `receipt.input_nullifiers` (zero network
        // calls in the common case). If quorum confirms `Spent | Pruned`, mark `ReclaimedBySelf`;
        // if `Unspent`, split, or offline, leave `Unclaimed` untouched while still crediting the
        // ML-DSA-65-verified received note so a compromised store cannot DoS importing real funds.
        let matching_outbox: Vec<(String, Hash32)> = self
            .data
            .sent_tokens
            .iter()
            .filter(|(_, sent)| {
                sent.fed_id == fed_id
                    && sent.tree_id == receipt.in_tree_id
                    && sent.state == SentTokenState::Unclaimed
                    && receipt.input_nullifiers.contains(&sent.nullifier)
            })
            .map(|(id, sent)| (id.clone(), sent.nullifier))
            .collect();

        if !matching_outbox.is_empty() {
            if let Ok(states) = self
                .checkstate_quorum_agreed(&fed_id, receipt.in_tree_id, &receipt.input_nullifiers)
                .await
            {
                for (sent_id, nf) in &matching_outbox {
                    let is_confirmed_spent = receipt
                        .input_nullifiers
                        .iter()
                        .zip(states.iter())
                        .any(|(cand_nf, st)| {
                            cand_nf == nf
                                && matches!(
                                    st,
                                    Some(NullifierState::Spent | NullifierState::Pruned)
                                )
                        });
                    if is_confirmed_spent {
                        if let Some(sent) = self.data.sent_tokens.get_mut(sent_id) {
                            if sent.state == SentTokenState::Unclaimed {
                                sent.state = SentTokenState::ReclaimedBySelf;
                            }
                        }
                    }
                }
                if !states.is_empty()
                    && states.iter().all(|st| {
                        matches!(st, Some(NullifierState::Spent | NullifierState::Pruned))
                    })
                {
                    let completed_rx_key = compute_completed_receive_key(
                        &fed_id,
                        receipt.in_tree_id,
                        &receipt.input_nullifiers,
                    );
                    self.record_completed_plain_receive(
                        completed_rx_key,
                        note.id.clone(),
                        receipt.swap_response.clone(),
                    );
                }
            }
        }

        self.save()?;
        Ok((note, inserted))
    }

    /// Batch helper calling [`Self::import_prepared_receive`] for each receipt in order.
    pub async fn import_prepared_receives(
        &mut self,
        receipts: &[PreparedReceiveReceipt],
    ) -> WalletResult<Vec<(WalletNote, bool)>> {
        let mut results = Vec::with_capacity(receipts.len());
        for receipt in receipts {
            results.push(self.import_prepared_receive(receipt).await?);
        }
        Ok(results)
    }

    // -----------------------------------------------------------------------
    // Melting (Write-Ahead Crash-Safe eCash -> Scruple L1 `xsl1:`/`xsl2:`)
    // -----------------------------------------------------------------------

    /// Melt eCash on `fed_id` directly to a Bech32m Scruple L1 address (`xsl1:` or `xsl2:`),
    /// persisting a write-ahead `PendingMeltRecord` BEFORE proving/broadcasting, attaching
    /// `refund_recovery_hint` on Path B (`use_refund_note = true`) committed in `bind_digest`,
    /// and tracking `PENDING`/`AWAITING_REFILL`/`BROADCAST`/`CONFIRMED`/`REFUNDED`.
    pub async fn melt(
        &mut self,
        fed_id: &Hash32,
        target_address: &str,
        amount_grains: u64,
        speed: MeltSpeed,
        use_refund_note: bool,
    ) -> WalletResult<MeltSubmission> {
        let (addr_ver, addr_hash) = parse_bech32m_for_network(target_address, self.data.network)?;
        if amount_grains < DUST_FLOOR {
            return Err(WalletError::InvalidArgument(format!(
                "melt amount {amount_grains} below DUST_FLOOR ({DUST_FLOOR})"
            )));
        }

        // M13 + C9: reconcile stale local note states & sync federation concurrently in 1 RTT!
        let (info, synced_root) = self.sync_notes_and_federation(fed_id).await?;
        let client = self.client_for(fed_id)?;
        let quote = client
            .create_melt_quote(&MeltQuoteRequest {
                address: target_address.to_string(),
                amount_grains,
                speed,
            })
            .await?;

        // H6: Strictly validate returned MeltQuote fields against caller request & quorum fee policy!
        if quote.amount_grains != amount_grains {
            return Err(WalletError::InvalidResponse(format!(
                "melt quote amount_grains {} does not match requested {amount_grains}",
                quote.amount_grains
            )));
        }
        if quote.address != target_address {
            return Err(WalletError::InvalidResponse(format!(
                "melt quote address {:?} does not match requested {:?}",
                quote.address, target_address
            )));
        }
        if quote.speed != speed {
            return Err(WalletError::InvalidResponse(format!(
                "melt quote speed {:?} does not match requested {speed:?}",
                quote.speed
            )));
        }
        let base_reserve = match speed {
            MeltSpeed::Batched => info.fees.min_melt_fee_reserve_grains,
            MeltSpeed::Immediate => info.fees.min_melt_fee_reserve_grains.saturating_mul(2),
        };
        let max_reasonable_fee_reserve = base_reserve.max(DUST_FLOOR).saturating_mul(4);
        if quote.fee_reserve_grains > max_reasonable_fee_reserve {
            return Err(WalletError::InvalidResponse(format!(
                "melt quote fee_reserve_grains {} exceeds safe ceiling {max_reasonable_fee_reserve} (quorum min_melt_fee_reserve_grains={})",
                quote.fee_reserve_grains, info.fees.min_melt_fee_reserve_grains
            )));
        }

        // Cross-check MeltQuote across >= M distinct guardians when N > 1 (H6 / H7 defense-in-depth).
        if client.urls().len() > 1 {
            let threshold = info.custody.threshold as usize;
            let qid = quote.quote_id.clone();
            cross_check_quote_quorum(
                &client,
                threshold,
                &[50],
                move |c, idx| {
                    let qid = qid.clone();
                    async move { c.get_melt_quote_at(&qid, idx).await }
                },
                |q_i| {
                    q_i.quote_id == quote.quote_id
                        && q_i.address == quote.address
                        && q_i.amount_grains == quote.amount_grains
                        && q_i.fee_reserve_grains == quote.fee_reserve_grains
                        && q_i.speed == quote.speed
                },
                format!(
                    "melt quote {} failed >= M ({threshold}) distinct guardian cross-check",
                    quote.quote_id
                ),
            )
            .await?;
        }

        let melt_amount = quote
            .amount_grains
            .checked_add(quote.fee_reserve_grains)
            .ok_or_else(|| WalletError::InvalidArgument("melt_amount overflow".into()))?;

        let selected = self.select_unspent_bearer_notes(fed_id, melt_amount, &info)?;
        let in_tree_id = selected[0].tree_id;
        let out_tree_id = info.trees.active_tree_id;
        let total_in: u64 = selected.iter().map(|n| n.amount).sum();
        let change_grains = total_in - melt_amount;

        let mut input_note_ids = Vec::with_capacity(selected.len());
        let mut input_nullifiers = Vec::with_capacity(selected.len());
        for n in &selected {
            input_note_ids.push(n.id.clone());
            input_nullifiers.push(n.nullifier()?);
        }

        let mut out_commitments = Vec::new();
        let mut recovery_hints = Vec::new();
        let mut pending_change_notes = Vec::new();

        if change_grains > 0 {
            let change_counter = self.data.counters.allocate_next(fed_id, out_tree_id)?;
            let derived =
                self.derive_hd_output(fed_id, out_tree_id, change_counter, change_grains)?;
            out_commitments.push(derived.commitment);
            recovery_hints.push(derived.recovery_hint);
            pending_change_notes.push(PendingOutputNote {
                fed_id: *fed_id,
                tree_id: out_tree_id,
                amount: change_grains,
                lock_hash: BEARER_LOCK_HASH,
                secret: *derived.secret,
                hd_counter: change_counter,
            });
        }

        // C2: On Path B (`use_refund_note`), encrypt a nonce-safe 68-byte `refund_recovery_hint`
        // for the exact Path-B refund note amount (`melt_amount`) and commit it into `bind_digest`!
        let (refund_note_id_opt, refund_lock_hash_opt, refund_recovery_hint, pending_refund_note) =
            if use_refund_note {
                let rf_counter = self.data.counters.allocate_next(fed_id, out_tree_id)?;
                let derived =
                    self.derive_hd_output(fed_id, out_tree_id, rf_counter, melt_amount)?;
                (
                    Some(derived.note_id),
                    Some(BEARER_LOCK_HASH),
                    Some(derived.recovery_hint),
                    Some(PendingOutputNote {
                        fed_id: *fed_id,
                        tree_id: out_tree_id,
                        amount: melt_amount,
                        lock_hash: BEARER_LOCK_HASH,
                        secret: *derived.secret,
                        hd_counter: rf_counter,
                    }),
                )
            } else {
                (None, None, None, None)
            };

        let request_id = random_request_id("melt");
        let bind_digest = compute_melt_bind_digest_with_refund(
            &request_id,
            &quote.quote_id,
            addr_ver,
            &addr_hash,
            quote.amount_grains,
            &refund_note_id_opt.unwrap_or([0u8; 32]),
            &refund_lock_hash_opt.unwrap_or(BEARER_LOCK_HASH),
            &recovery_hints,
            refund_recovery_hint.as_ref(),
        );

        // C1: WAL persist-before-broadcast — mark inputs `PendingMelt` & `fsync` `PendingMeltRecord`
        // BEFORE proving or calling `client.melt(...)`!
        self.set_notes_state(
            &input_note_ids,
            WalletNoteState::PendingMelt {
                quote_id: quote.quote_id.clone(),
            },
        );
        self.data.pending_melts.insert(
            quote.quote_id.clone(),
            PendingMeltRecord {
                quote_id: quote.quote_id.clone(),
                request_id,
                fed_id: *fed_id,
                in_tree_id,
                out_tree_id,
                target_address: target_address.to_string(),
                amount_grains: quote.amount_grains,
                fee_reserve_grains: quote.fee_reserve_grains,
                input_note_ids,
                input_nullifiers,
                pending_change_notes,
                pending_refund_note,
                refund_note_id: refund_note_id_opt,
                refund_lock_hash: refund_lock_hash_opt,
                refund_recovery_hint,
                out_commitments,
                bind_digest,
                recovery_hints,
                submitted: false,
                state: MeltState::Unpaid,
                l1_txid: None,
            },
        );
        self.save()?;

        self.execute_pending_melt_with_root(&quote.quote_id, Some(&synced_root))
            .await
    }

    /// Execute or idempotently retry a persisted write-ahead `PendingMeltRecord`.
    pub async fn execute_pending_melt(&mut self, quote_id: &str) -> WalletResult<MeltSubmission> {
        self.execute_pending_melt_with_root(quote_id, None).await
    }

    async fn execute_pending_melt_with_root(
        &mut self,
        quote_id: &str,
        known_root: Option<&VerifiedMerkleRoot>,
    ) -> WalletResult<MeltSubmission> {
        let rec = self
            .data
            .pending_melts
            .get(quote_id)
            .cloned()
            .ok_or_else(|| {
                WalletError::InvalidArgument(format!("unknown pending melt {quote_id}"))
            })?;
        let fed_id = rec.fed_id;
        let melt_amount = rec
            .amount_grains
            .checked_add(rec.fee_reserve_grains)
            .ok_or_else(|| WalletError::InvalidArgument("melt_amount overflow".into()))?;

        let selected = self.load_notes_by_ids(&rec.input_note_ids, &format!("melt {quote_id}"))?;

        let (input_witnesses, nullifiers, in_lock_hashes, anchor_root) = self
            .prepare_input_witnesses_with_root(&fed_id, rec.in_tree_id, &selected, known_root)
            .await?;

        let out_witnesses: Vec<OutputNoteWitness> = rec
            .pending_change_notes
            .iter()
            .map(|c| OutputNoteWitness {
                out_note_id: compute_note_id(&c.secret),
                out_amount: c.amount,
                out_lock_hash: c.lock_hash,
            })
            .collect();
        let change_grains: u64 = rec.pending_change_notes.iter().map(|c| c.amount).sum();

        let pub_inputs = SwapMeltPublicInputs {
            federation_id: fed_id,
            in_tree_id: rec.in_tree_id,
            out_tree_id: rec.out_tree_id,
            anchor_root,
            nullifiers: nullifiers.clone(),
            out_commitments: rec.out_commitments.clone(),
            in_lock_hashes: in_lock_hashes.clone(),
            melt_amount,
            fee: 0,
            bind_digest: rec.bind_digest,
        };
        let witness = SwapMeltWitness {
            inputs: input_witnesses,
            outputs: out_witnesses,
        };

        let proof = prove_blocking(pub_inputs, witness).await?;
        let melt_req = MeltRequest {
            request_id: rec.request_id.clone(),
            quote_id: rec.quote_id.clone(),
            in_tree_id: rec.in_tree_id,
            out_tree_id: rec.out_tree_id,
            anchor_root,
            nullifiers,
            out_commitments: rec.out_commitments.clone(),
            in_lock_hashes,
            fee: 0,
            bind_digest: rec.bind_digest,
            stark_proof_b64: BASE64_STD.encode(proof.as_bytes()),
            lock_witnesses: Vec::new(),
            refund_note_id: rec.refund_note_id,
            refund_lock_hash: rec.refund_lock_hash,
            recovery_hints: rec.recovery_hints.clone(),
            refund_recovery_hint: rec.refund_recovery_hint.clone(),
        };

        let client = self.client_for(&fed_id)?;
        let resp = match client.melt(&melt_req).await {
            Ok(r) => r,
            Err(err @ WalletError::Api { status: 409, .. }) => {
                // If a concurrent clone already finalized spending these input nullifiers on a
                // different quote, clear our stale unsubmitted `PendingMeltRecord` immediately so
                // `pending_melt_grains` is never left inflated, while still returning the 409.
                let _ = self
                    .try_reconcile_conflicted_unsubmitted_melt(&fed_id, &rec)
                    .await;
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        let quote = client.get_melt_quote(&rec.quote_id).await?;

        if let Some(m) = self.data.pending_melts.get_mut(quote_id) {
            m.submitted = true;
            m.state = resp.state;
            m.l1_txid = resp.l1_txid;
        }
        self.save()?;

        Ok(MeltSubmission {
            quote,
            response: resp,
            melt_amount_grains: melt_amount,
            fee_reserve_grains: rec.fee_reserve_grains,
            change_grains,
        })
    }

    /// Poll a submitted melt quote and reconcile local wallet state on `CONFIRMED`, `REFUNDED`,
    /// or `EXPIRED` (supporting both Path A clean un-spend and Path B BFT refund-note mint,
    /// requiring `>= M` guardian agreement on terminal states when `N > 1`, strict Path-A/B
    /// invariants, subtree verification BEFORE marking inputs `Spent`, and WAL rollback on
    /// quorum `404`/`Expired` + `UNSPENT` nullifiers per H7!).
    pub async fn poll_melt(&mut self, fed_id: &Hash32, quote_id: &str) -> WalletResult<MeltQuote> {
        let client = self.client_for(fed_id)?;
        let threshold = self.federation_threshold(fed_id)?;
        let pending_rec = self.data.pending_melts.get(quote_id).cloned();

        enum MeltPollOutcome {
            QuorumNotFound,
            TerminalVerified(MeltQuote),
            NonTerminal(MeltQuote),
        }

        let outcome = if client.urls().len() == 1 {
            match client.get_melt_quote_at(quote_id, 0).await {
                Ok(q) => {
                    if q.quote_id != quote_id {
                        return Err(WalletError::InvalidResponse(format!(
                            "melt quote response quote_id {:?} does not match requested {:?}",
                            q.quote_id, quote_id
                        )));
                    }
                    if matches!(
                        q.state,
                        MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
                    ) {
                        MeltPollOutcome::TerminalVerified(q)
                    } else {
                        MeltPollOutcome::NonTerminal(q)
                    }
                }
                Err(WalletError::Api { status: 404, .. }) => MeltPollOutcome::QuorumNotFound,
                Err(e) => return Err(e),
            }
        } else {
            let qid = quote_id.to_string();
            let mut set = spawn_guardian_fanout(&client, move |c, idx| {
                let qid = qid.clone();
                async move { c.get_melt_quote_at(&qid, idx).await }
            });

            #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
            enum TerminalKey {
                Confirmed {
                    l1_txid: Option<Hash32>,
                    change_leaf_indices: Vec<u32>,
                    refund_leaf_index: Option<u32>,
                },
                Refunded {
                    change_leaf_indices: Vec<u32>,
                    refund_leaf_index: Option<u32>,
                },
                Expired,
            }

            let mut terminal_counts: BTreeMap<TerminalKey, (usize, MeltQuote)> = BTreeMap::new();
            let mut non_terminal_quotes: Vec<MeltQuote> = Vec::new();
            let mut valid_responses = 0usize;
            let mut not_found_count = 0usize;
            let mut last_err: Option<WalletError> = None;
            let mut early_outcome: Option<MeltPollOutcome> = None;

            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok(Ok(q)) if q.quote_id == quote_id => {
                        valid_responses += 1;
                        let key_opt = match q.state {
                            MeltState::Confirmed => Some(TerminalKey::Confirmed {
                                l1_txid: q.l1_txid,
                                change_leaf_indices: q.change_leaf_indices.clone(),
                                refund_leaf_index: q.refund_leaf_index,
                            }),
                            MeltState::Refunded => Some(TerminalKey::Refunded {
                                change_leaf_indices: q.change_leaf_indices.clone(),
                                refund_leaf_index: q.refund_leaf_index,
                            }),
                            MeltState::Expired => Some(TerminalKey::Expired),
                            _ => None,
                        };
                        if let Some(tk) = key_opt {
                            let entry = terminal_counts.entry(tk).or_insert((0, q));
                            entry.0 += 1;
                            if entry.0 >= threshold {
                                early_outcome =
                                    Some(MeltPollOutcome::TerminalVerified(entry.1.clone()));
                                break;
                            }
                        } else {
                            non_terminal_quotes.push(q);
                        }
                    }
                    Ok(Ok(q)) => {
                        last_err = Some(WalletError::InvalidResponse(format!(
                            "melt quote response quote_id {:?} != {:?}",
                            q.quote_id, quote_id
                        )));
                    }
                    Ok(Err(WalletError::Api { status: 404, .. })) => {
                        not_found_count += 1;
                        if not_found_count >= threshold {
                            early_outcome = Some(MeltPollOutcome::QuorumNotFound);
                            break;
                        }
                    }
                    Ok(Err(e)) => last_err = Some(e),
                    Err(e) => {
                        last_err = Some(WalletError::Transport(format!(
                            "poll_melt task join error: {e}"
                        )));
                    }
                }
            }

            if let Some(eo) = early_outcome {
                eo
            } else if valid_responses + not_found_count < threshold {
                return Err(last_err.unwrap_or_else(|| {
                    WalletError::Transport(format!(
                        "insufficient guardians responded to poll_melt for {quote_id} (< threshold {threshold})"
                    ))
                }));
            } else if let Some(q) = non_terminal_quotes.into_iter().next() {
                MeltPollOutcome::NonTerminal(q)
            } else {
                return Err(WalletError::InvalidResponse(format!(
                    "guardians disagree on terminal melt state for {quote_id} (< threshold {threshold} agreement)"
                )));
            }
        };

        let quote = match outcome {
            MeltPollOutcome::QuorumNotFound => {
                if let Some(rec) = &pending_rec {
                    let _ = self.try_rollback_pending_melt(fed_id, rec).await?;
                }
                return Err(WalletError::Api {
                    status: 404,
                    code: 404,
                    detail: format!("melt quote {quote_id} not found across guardian quorum"),
                });
            }
            MeltPollOutcome::NonTerminal(q) => {
                let mut changed = false;
                if let Some(m) = self.data.pending_melts.get_mut(quote_id) {
                    if !matches!(
                        m.state,
                        MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
                    ) {
                        if m.state != q.state {
                            m.state = q.state;
                            changed = true;
                        }
                        if q.l1_txid.is_some() && m.l1_txid != q.l1_txid {
                            m.l1_txid = q.l1_txid;
                            changed = true;
                        }
                    }
                }
                if changed {
                    self.save()?;
                }
                return Ok(q);
            }
            MeltPollOutcome::TerminalVerified(q) => q,
        };

        let Some(rec) = pending_rec else {
            return Ok(quote);
        };

        match quote.state {
            MeltState::Confirmed if rec.state != MeltState::Confirmed => {
                // H7: Strict Confirmed invariants: must carry l1_txid, no refund_leaf_index,
                // and exact change_leaf_indices length. Verify ALL change subtrees BEFORE mutating!
                if quote.l1_txid.is_none() {
                    return Err(WalletError::InvalidResponse(
                        "confirmed melt quote missing l1_txid".into(),
                    ));
                }
                if quote.refund_leaf_index.is_some() {
                    return Err(WalletError::InvalidResponse(
                        "confirmed melt quote unexpectedly contains refund_leaf_index".into(),
                    ));
                }
                if quote.change_leaf_indices.len() != rec.pending_change_notes.len() {
                    return Err(WalletError::InvalidResponse(format!(
                        "confirmed melt quote returned {} change_leaf_indices, expected {}",
                        quote.change_leaf_indices.len(),
                        rec.pending_change_notes.len()
                    )));
                }

                let verified_changes = self
                    .verify_pending_outputs(&rec.pending_change_notes, &quote.change_leaf_indices)
                    .await?;
                self.set_notes_state(&rec.input_note_ids, WalletNoteState::Spent);
                self.commit_verified_pending_outputs(verified_changes);
            }
            MeltState::Refunded if rec.state != MeltState::Refunded => {
                // H7: Enforce strict Path-A vs Path-B invariants BEFORE mutating any local notes!
                match &rec.pending_refund_note {
                    None => {
                        // Path A (Clean Un-spend): MUST NOT have refund_leaf_index or change_leaf_indices!
                        if quote.refund_leaf_index.is_some() {
                            return Err(WalletError::InvalidResponse(
                                "Path-A melt received Refunded with unexpected refund_leaf_index"
                                    .into(),
                            ));
                        }
                        if !quote.change_leaf_indices.is_empty() {
                            return Err(WalletError::InvalidResponse(format!(
                                "Path-A melt received Refunded with {} unexpected change_leaf_indices",
                                quote.change_leaf_indices.len()
                            )));
                        }
                        self.set_notes_state(&rec.input_note_ids, WalletNoteState::Unspent);
                    }
                    Some(rf) => {
                        // Path B (Refund Note Mint): MUST have refund_leaf_index AND exact change_leaf_indices len!
                        let refund_leaf = quote.refund_leaf_index.ok_or_else(|| {
                            WalletError::InvalidResponse(
                                "Path-B melt received Refunded without refund_leaf_index".into(),
                            )
                        })?;
                        if quote.change_leaf_indices.len() != rec.pending_change_notes.len() {
                            return Err(WalletError::InvalidResponse(format!(
                                "Path-B refunded melt returned {} change_leaf_indices, expected {}",
                                quote.change_leaf_indices.len(),
                                rec.pending_change_notes.len()
                            )));
                        }

                        // Verify refund leaf AND all change leaves via subtree BEFORE mutating inputs!
                        let verified_refund = self
                            .verify_pending_outputs(std::slice::from_ref(rf), &[refund_leaf])
                            .await?;
                        let verified_changes = self
                            .verify_pending_outputs(
                                &rec.pending_change_notes,
                                &quote.change_leaf_indices,
                            )
                            .await?;

                        // All subtree verifications succeeded — atomically mark inputs Spent & add notes.
                        self.set_notes_state(&rec.input_note_ids, WalletNoteState::Spent);
                        self.commit_verified_pending_outputs(verified_refund);
                        self.commit_verified_pending_outputs(verified_changes);
                    }
                }
            }
            MeltState::Expired
                if rec.state != MeltState::Expired
                    && self.try_rollback_pending_melt(fed_id, &rec).await? =>
            {
                // H7 WAL rollback: quorum confirmed Expired AND quorum `/v1/checkstate`
                // confirmed all input nullifiers are UNSPENT -> PendingMelt rolled back.
                return Ok(quote);
            }
            _ => {}
        }

        if let Some(m) = self.data.pending_melts.get_mut(quote_id) {
            m.state = quote.state;
            m.l1_txid = quote.l1_txid;
        }
        self.save()?;
        Ok(quote)
    }

    /// Roll back a `PendingMeltRecord` and restore its input notes to `Unspent` ONLY if
    /// quorum-verified `/v1/checkstate` confirms ALL input nullifiers are `UNSPENT` (H7).
    async fn try_rollback_pending_melt(
        &mut self,
        fed_id: &Hash32,
        rec: &PendingMeltRecord,
    ) -> WalletResult<bool> {
        let mut nfs = rec.input_nullifiers.clone();
        if nfs.is_empty() {
            for id in &rec.input_note_ids {
                if let Some(note) = self.data.notes.iter().find(|n| n.id == *id) {
                    nfs.push(note.nullifier()?);
                }
            }
        }
        if nfs.is_empty() {
            return Ok(false);
        }
        let states = match self.checkstate_private(fed_id, rec.in_tree_id, &nfs).await {
            Ok(s) => s,
            Err(_) => return Ok(false),
        };
        if !states.iter().all(|&s| s == NullifierState::Unspent) {
            return Ok(false);
        }
        self.set_notes_state(&rec.input_note_ids, WalletNoteState::Unspent);
        self.data.pending_melts.remove(&rec.quote_id);
        self.save()?;
        Ok(true)
    }

    async fn try_rollback_if_quote_gone_or_expired(
        &mut self,
        fed_id: &Hash32,
        rec: &PendingMeltRecord,
    ) -> WalletResult<bool> {
        let client = self.client_for(fed_id)?;
        let threshold = self.federation_threshold(fed_id)?;

        let gone_or_expired = if client.urls().len() == 1 {
            match client.get_melt_quote_at(&rec.quote_id, 0).await {
                Ok(q) => q.state == MeltState::Expired,
                Err(WalletError::Api { status: 404, .. }) => true,
                Err(_) => false,
            }
        } else {
            let qid = rec.quote_id.clone();
            let mut set = spawn_guardian_fanout(&client, move |c, idx| {
                let qid = qid.clone();
                async move { c.get_melt_quote_at(&qid, idx).await }
            });
            let mut confirm_count = 0usize;
            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok(Ok(q)) if q.quote_id == rec.quote_id && q.state == MeltState::Expired => {
                        confirm_count += 1;
                    }
                    Ok(Err(WalletError::Api { status: 404, .. })) => {
                        confirm_count += 1;
                    }
                    _ => {}
                }
                if confirm_count >= threshold {
                    break;
                }
            }
            confirm_count >= threshold
        };

        if gone_or_expired {
            self.try_rollback_pending_melt(fed_id, rec).await
        } else {
            Ok(false)
        }
    }

    /// Reconcile an unsubmitted `PendingMeltRecord` whose submission hit `409 Conflict` (e.g.
    /// cloned wallet concurrently spent the same notes in another melt/swap).
    ///
    /// - If quorum `get_melt_quote` shows OUR quote actually progressed past `Unpaid` (dropped HTTP
    ///   response after commit), marks `submitted = true` and returns `Ok(false)` so the caller
    ///   proceeds to `poll_melt`.
    /// - If quorum `get_melt_quote` confirms OUR quote is still `Unpaid`, `Expired`, or `404` AND
    ///   quorum `/v1/checkstate` definitively resolves every input (`Spent`/`Pruned`/`Unspent`)
    ///   with at least one already `Spent`/`Pruned` elsewhere, marks `Spent`/`Pruned` inputs
    ///   `Spent`, restores any still-`Unspent` inputs to `Unspent`, removes the stale
    ///   `PendingMeltRecord`, and returns `Ok(true)`. If any input is still `Pending` or lacks
    ///   quorum agreement, keeps the record intact for the next `recover_pending` so no note is
    ///   ever orphaned in `PendingMelt`.
    async fn try_reconcile_conflicted_unsubmitted_melt(
        &mut self,
        fed_id: &Hash32,
        rec: &PendingMeltRecord,
    ) -> WalletResult<bool> {
        let client = self.client_for(fed_id)?;
        let threshold = self.federation_threshold(fed_id)?;

        enum QuoteStatus {
            NeverSubmitted,
            AlreadySubmitted(MeltState),
            Unknown,
        }

        let status = if client.urls().len() == 1 {
            match client.get_melt_quote_at(&rec.quote_id, 0).await {
                Ok(q) if q.quote_id == rec.quote_id => match q.state {
                    MeltState::Unpaid | MeltState::Expired => QuoteStatus::NeverSubmitted,
                    other => QuoteStatus::AlreadySubmitted(other),
                },
                Err(WalletError::Api { status: 404, .. }) => QuoteStatus::NeverSubmitted,
                _ => QuoteStatus::Unknown,
            }
        } else {
            let qid = rec.quote_id.clone();
            let mut set = spawn_guardian_fanout(&client, move |c, idx| {
                let qid = qid.clone();
                async move { c.get_melt_quote_at(&qid, idx).await }
            });
            let mut never_count = 0usize;
            let mut submitted_count = 0usize;
            let mut submitted_state = MeltState::Pending;
            let mut resolved = QuoteStatus::Unknown;
            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok(Ok(q)) if q.quote_id == rec.quote_id => match q.state {
                        MeltState::Unpaid | MeltState::Expired => never_count += 1,
                        other => {
                            submitted_count += 1;
                            submitted_state = other;
                        }
                    },
                    Ok(Err(WalletError::Api { status: 404, .. })) => never_count += 1,
                    _ => {}
                }
                if never_count >= threshold {
                    resolved = QuoteStatus::NeverSubmitted;
                    break;
                }
                if submitted_count >= threshold {
                    resolved = QuoteStatus::AlreadySubmitted(submitted_state);
                    break;
                }
            }
            resolved
        };

        match status {
            QuoteStatus::AlreadySubmitted(st) => {
                if let Some(m) = self.data.pending_melts.get_mut(&rec.quote_id) {
                    m.submitted = true;
                    m.state = st;
                    self.save()?;
                }
                return Ok(false);
            }
            QuoteStatus::Unknown => return Ok(false),
            QuoteStatus::NeverSubmitted => {}
        }

        let mut note_nf_pairs: Vec<(String, Hash32)> = Vec::with_capacity(rec.input_note_ids.len());
        if rec.input_nullifiers.len() == rec.input_note_ids.len()
            && !rec.input_nullifiers.is_empty()
        {
            for (id, &nf) in rec.input_note_ids.iter().zip(&rec.input_nullifiers) {
                note_nf_pairs.push((id.clone(), nf));
            }
        } else {
            for id in &rec.input_note_ids {
                if let Some(note) = self.data.notes.iter().find(|n| n.id == *id) {
                    note_nf_pairs.push((id.clone(), note.nullifier()?));
                }
            }
        }
        if note_nf_pairs.is_empty() {
            return Ok(false);
        }

        let nfs: Vec<Hash32> = note_nf_pairs.iter().map(|(_, nf)| *nf).collect();
        let states = match self
            .checkstate_quorum_agreed(fed_id, rec.in_tree_id, &nfs)
            .await
        {
            Ok(s) => s,
            Err(_) => return Ok(false),
        };

        let any_spent_elsewhere = states
            .iter()
            .any(|s| matches!(s, Some(NullifierState::Spent | NullifierState::Pruned)));
        let all_resolved = states.iter().all(|s| {
            matches!(
                s,
                Some(NullifierState::Spent | NullifierState::Pruned | NullifierState::Unspent)
            )
        });
        if !any_spent_elsewhere || !all_resolved {
            return Ok(false);
        }

        for ((note_id, _), st) in note_nf_pairs.iter().zip(states.iter()) {
            if let Some(note) = self.data.notes.iter_mut().find(|n| n.id == *note_id) {
                match st {
                    Some(NullifierState::Spent | NullifierState::Pruned) => {
                        note.state = WalletNoteState::Spent;
                    }
                    Some(NullifierState::Unspent) => {
                        note.state = WalletNoteState::Unspent;
                    }
                    _ => unreachable!("all_resolved verified every input"),
                }
            }
        }
        self.data.pending_melts.remove(&rec.quote_id);
        self.save()?;
        Ok(true)
    }

    // -----------------------------------------------------------------------
    // Crash Recovery (`recover_pending`)
    // -----------------------------------------------------------------------

    /// Resume and reconcile all interrupted write-ahead operations (`PendingSend`, `PendingMelt`,
    /// `PendingReceive`, and `PendingMint`) after a process crash or dropped HTTP connection.
    pub async fn recover_pending(&mut self) -> WalletResult<RecoverySummary> {
        let mut summary = RecoverySummary::default();

        // 1. Resume interrupted sends (`PendingSendRecord`).
        let send_ids: Vec<String> = self.data.pending_sends.keys().cloned().collect();
        for req_id in send_ids {
            match self.resume_pending_send(&req_id).await {
                Ok(res) => summary.recovered_sends.push(res),
                Err(e) => summary.errors.push(format!("send {req_id}: {e}")),
            }
        }

        // 2. Resume interrupted mints (`PendingMintQuoteRecord` with allocated counter or Paid).
        let mint_candidates: Vec<(Hash32, String)> = self
            .data
            .pending_mint_quotes
            .values()
            .filter(|pq| {
                pq.allocated_counter.is_some()
                    && !matches!(
                        pq.quote.state,
                        MintQuoteState::Expired | MintQuoteState::DoubleSpendDetected
                    )
            })
            .map(|pq| (pq.fed_id, pq.quote.quote_id.clone()))
            .collect();
        for (fed_id, qid) in mint_candidates {
            match self.mint(&fed_id, &qid).await {
                Ok((_note, _resp)) => summary.recovered_mints.push(qid),
                Err(e) => summary.errors.push(format!("mint {qid}: {e}")),
            }
        }

        // 2b. Discover and mint any newly `PAID` primary quotes as well as any `PAID` supplemental
        //     quotes (`additional_quote_ids`) on tracked primary quotes (from top-ups or auto-split
        //     oversized deposits), using read-only quorum polls to avoid per-quote disk saves.
        let primary_quote_refs: Vec<(String, Hash32, u64)> = {
            let mut seen = BTreeSet::new();
            let mut out = Vec::new();
            for (qid, pq) in &self.data.pending_mint_quotes {
                if !qid.contains("_ext_") && seen.insert(qid.clone()) {
                    out.push((qid.clone(), pq.fed_id, pq.quote.monitor_until_unix));
                }
            }
            for (qid, r) in &self.data.recent_issued_mint_quotes {
                if !qid.contains("_ext_") && seen.insert(qid.clone()) {
                    out.push((qid.clone(), r.fed_id, r.monitor_until_unix));
                }
            }
            out
        };
        let mut stale_issued_refs = Vec::new();
        let mut dirty_mint_cleanup = false;
        for (primary_qid, fed_id, monitor_until_unix) in primary_quote_refs {
            let fed_key = hex::encode(fed_id);
            let Some(fed_rec) = self.data.federations.get(&fed_key) else {
                stale_issued_refs.push(primary_qid);
                continue;
            };
            if fed_rec.info.epoch_timestamp > monitor_until_unix && monitor_until_unix > 0 {
                stale_issued_refs.push(primary_qid);
                continue;
            }
            let primary_quote = match self.fetch_mint_quote_quorum(&fed_id, &primary_qid).await {
                Ok(q) => q,
                Err(WalletError::Api { status: 404, .. }) => {
                    stale_issued_refs.push(primary_qid);
                    continue;
                }
                Err(_) => continue,
            };
            if primary_quote.state == MintQuoteState::Paid {
                match self
                    .mint_exact_with_quote(&fed_id, primary_quote.clone(), None)
                    .await
                {
                    Ok((_note, _resp)) => summary.recovered_mints.push(primary_qid.clone()),
                    Err(e) => summary.errors.push(format!("mint {primary_qid}: {e}")),
                }
            } else if primary_quote.state == MintQuoteState::Issued
                && self
                    .data
                    .pending_mint_quotes
                    .get(&primary_qid)
                    .is_some_and(|r| r.allocated_counter.is_none())
            {
                self.data.pending_mint_quotes.remove(&primary_qid);
                dirty_mint_cleanup = true;
            }
            for sup_id in &primary_quote.additional_quote_ids {
                let Ok(sup) = self.fetch_mint_quote_quorum(&fed_id, sup_id).await else {
                    continue;
                };
                if sup.state == MintQuoteState::Paid
                    || (sup.state == MintQuoteState::Issued
                        && self.has_allocated_mint_counter(sup_id))
                {
                    match self.mint_exact_with_quote(&fed_id, sup, None).await {
                        Ok((_note, _resp)) => summary.recovered_mints.push(sup_id.clone()),
                        Err(e) => summary.errors.push(format!("mint {sup_id}: {e}")),
                    }
                } else if sup.state == MintQuoteState::Issued
                    && self.data.pending_mint_quotes.remove(sup_id).is_some()
                {
                    dirty_mint_cleanup = true;
                }
            }
        }
        if !stale_issued_refs.is_empty() || dirty_mint_cleanup {
            for k in stale_issued_refs {
                self.data.recent_issued_mint_quotes.remove(&k);
            }
            let _ = self.save();
        }

        // 3. Resume interrupted receives (`PendingReceiveRecord` with stored `token_str`),
        //    reconciling `409 Conflict` via quorum `/v1/checkstate` + `/v1/restore` so a raced or
        //    parameter-conflicted swap never permanently wedges the wallet at balance 0 (#5).
        let rx_records: Vec<(String, PendingReceiveRecord)> = self
            .data
            .pending_receives
            .iter()
            .filter(|(_, r)| !r.token_str.is_empty())
            .map(|(k, r)| (k.clone(), r.clone()))
            .collect();
        for (key, rec) in rx_records {
            let res = match rec.mode {
                PendingReceiveMode::Plain => self.receive(&rec.token_str).await,
                PendingReceiveMode::HtlcClaim { preimage } => {
                    self.htlc_claim(&rec.token_str, preimage).await
                }
                PendingReceiveMode::Refund => self.htlc_refund(&rec.token_str).await,
            };
            match res {
                Ok((note, _)) => summary.recovered_receives.push(note.id),
                Err(WalletError::Api { status: 409, .. }) => {
                    match self.reconcile_conflicted_pending_receive(&key, &rec).await {
                        Ok(recovered_ids) => {
                            summary.recovered_receives.extend(recovered_ids);
                        }
                        Err(e2) => summary.errors.push(format!("receive {key}: {e2}")),
                    }
                }
                Err(e) => summary.errors.push(format!("receive {key}: {e}")),
            }
        }

        // 4. Resume unsubmitted melts & poll in-flight melts (`PendingMeltRecord`).
        let melt_items: Vec<(Hash32, String, bool, MeltState)> = self
            .data
            .pending_melts
            .values()
            .filter(|m| {
                !matches!(
                    m.state,
                    MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
                )
            })
            .map(|m| (m.fed_id, m.quote_id.clone(), m.submitted, m.state))
            .collect();
        for (fed_id, qid, submitted, _st) in melt_items {
            if !submitted {
                // Fast-path pre-check BEFORE burning CPU on a STARK proof: if a concurrent clone
                // already finalized spending these nullifiers elsewhere, or if our own quote
                // actually committed on a dropped HTTP response, reconcile immediately!
                if let Some(rec) = self.data.pending_melts.get(&qid).cloned() {
                    if self
                        .try_reconcile_conflicted_unsubmitted_melt(&fed_id, &rec)
                        .await
                        .unwrap_or(false)
                    {
                        summary.recovered_melts.push(qid.clone());
                        continue;
                    }
                    if self
                        .data
                        .pending_melts
                        .get(&qid)
                        .is_some_and(|m| m.submitted)
                    {
                        // Our quote actually committed earlier (dropped HTTP response); record it
                        // as recovered and proceed straight to `poll_melt`.
                        summary.recovered_melts.push(qid.clone());
                    } else if self
                        .try_rollback_if_quote_gone_or_expired(&fed_id, &rec)
                        .await
                        .unwrap_or(false)
                    {
                        summary.recovered_melts.push(qid.clone());
                        continue;
                    } else {
                        match self.execute_pending_melt(&qid).await {
                            Ok(_) => summary.recovered_melts.push(qid.clone()),
                            Err(e) => {
                                if !self.data.pending_melts.contains_key(&qid) {
                                    summary.recovered_melts.push(qid.clone());
                                    continue;
                                }
                                if let Some(rec2) = self.data.pending_melts.get(&qid).cloned() {
                                    if matches!(e, WalletError::Api { status: 409, .. }) {
                                        if self
                                            .try_reconcile_conflicted_unsubmitted_melt(
                                                &fed_id, &rec2,
                                            )
                                            .await
                                            .unwrap_or(false)
                                        {
                                            summary.recovered_melts.push(qid.clone());
                                            continue;
                                        }
                                        if self
                                            .data
                                            .pending_melts
                                            .get(&qid)
                                            .is_some_and(|m| m.submitted)
                                        {
                                            summary.recovered_melts.push(qid.clone());
                                            // Proceed to `poll_melt` below.
                                        } else {
                                            summary.errors.push(format!("melt submit {qid}: {e}"));
                                            continue;
                                        }
                                    } else if self
                                        .try_rollback_if_quote_gone_or_expired(&fed_id, &rec2)
                                        .await
                                        .unwrap_or(false)
                                    {
                                        summary.recovered_melts.push(qid.clone());
                                        continue;
                                    } else {
                                        summary.errors.push(format!("melt submit {qid}: {e}"));
                                        continue;
                                    }
                                } else {
                                    summary.errors.push(format!("melt submit {qid}: {e}"));
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
            match self.poll_melt(&fed_id, &qid).await {
                Ok(q) => {
                    if matches!(
                        q.state,
                        MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
                    ) && !summary.recovered_melts.contains(&qid)
                    {
                        summary.recovered_melts.push(qid);
                    }
                }
                Err(WalletError::Api { status: 404, .. })
                    if !self.data.pending_melts.contains_key(&qid) =>
                {
                    if !summary.recovered_melts.contains(&qid) {
                        summary.recovered_melts.push(qid);
                    }
                }
                Err(e) => summary.errors.push(format!("melt poll {qid}: {e}")),
            }
        }

        Ok(summary)
    }

    /// Reconcile a `PendingReceiveRecord` that returned `409 Conflict` on retry (#5):
    /// 1. Quorum-verify via `/v1/checkstate` whether the token's primary input nullifier is
    ///    already `Spent` or `Pruned`.
    /// 2. Run `/v1/restore` across this wallet's HD counters for the federation to discover and
    ///    import any unspent on-chain note that landed from a raced/interrupted swap.
    /// 3. Once the input nullifier is confirmed `Spent`/`Pruned`, remove the stale
    ///    `PendingReceiveRecord` so `recover_pending()` converges cleanly instead of looping 409.
    async fn reconcile_conflicted_pending_receive(
        &mut self,
        pending_rx_key: &str,
        rec: &PendingReceiveRecord,
    ) -> WalletResult<Vec<String>> {
        let token = TokenV1::decode_string(&rec.token_str)?;
        let fed_id = token.fed_id;
        let first_note = token.notes.first().ok_or_else(|| {
            WalletError::InvalidArgument("pending receive token has no notes".into())
        })?;
        let in_tree_id = first_note.tree_id;
        let lock_hash = match &first_note.lock_desc {
            Some(raw) => LockDescriptor::from_bytes(raw)?.lock_hash(),
            None => BEARER_LOCK_HASH,
        };
        let cm = compute_commitment(
            &fed_id,
            in_tree_id,
            first_note.amount,
            &lock_hash,
            &compute_note_id(&first_note.secret),
        )?;
        let nf0 = compute_nullifier(&fed_id, in_tree_id, &cm, &first_note.secret);

        let states = self
            .checkstate_quorum_agreed(&fed_id, in_tree_id, &[nf0])
            .await?;
        let is_spent = matches!(
            states.first().copied().flatten(),
            Some(NullifierState::Spent | NullifierState::Pruned)
        );
        if !is_spent {
            return Err(WalletError::Api {
                status: 409,
                code: 409,
                detail:
                    "swap returned 409 conflict while input nullifier is not quorum-confirmed SPENT"
                        .into(),
            });
        }

        let before_ids: BTreeSet<String> = self.data.notes.iter().map(|n| n.id.clone()).collect();
        let peek = self.data.counters.peek(&fed_id, rec.out_tree_id);
        let gap_limit = peek.max(rec.hd_counter).saturating_add(16).max(32);
        let _ = self.restore_federation(&fed_id, gap_limit).await?;

        self.data.pending_receives.remove(pending_rx_key);
        self.save()?;

        let new_ids: Vec<String> = self
            .data
            .notes
            .iter()
            .filter(|n| !before_ids.contains(&n.id))
            .map(|n| n.id.clone())
            .collect();
        Ok(new_ids)
    }

    // -----------------------------------------------------------------------
    // Privacy-Preserving `/v1/restore` & `/v1/checkstate` (§6.5 & §8.5)
    // -----------------------------------------------------------------------

    /// Internal quorum-verified `/v1/checkstate` helper (H9):
    /// - When `N == 1`, queries the single gateway with padded/shuffled decoys.
    /// - When `N > 1`, queries distinct guardians concurrently (generating an INDEPENDENT
    ///   padded/shuffled batch per guardian to preserve §8.5 privacy) and returns `Some(state)`
    ///   ONLY when `>= M` distinct guardians agree on that state (or `Spent | Pruned`), and
    ///   `None` on split votes so callers never wipe local notes or accept spoofed `UNSPENT`.
    async fn checkstate_quorum_agreed(
        &self,
        fed_id: &Hash32,
        tree_id: u32,
        real_nullifiers: &[Hash32],
    ) -> WalletResult<Vec<Option<NullifierState>>> {
        if real_nullifiers.is_empty() {
            return Ok(Vec::new());
        }
        let client = self.client_for(fed_id)?;
        let threshold = self.federation_threshold(fed_id)?;
        checkstate_quorum_agreed_for_client(&client, threshold, tree_id, real_nullifiers).await
    }

    /// Execute a padded, shuffled, quorum-verified `/v1/checkstate` query per SIP-0002 §8.5
    /// and H9 (padding with random 32-byte decoys to minimum 32 and multiples of 32 independently
    /// per guardian, requiring `>= M` distinct guardians to agree when `N > 1`).
    pub async fn checkstate_private(
        &self,
        fed_id: &Hash32,
        tree_id: u32,
        real_nullifiers: &[Hash32],
    ) -> WalletResult<Vec<NullifierState>> {
        let agreed = self
            .checkstate_quorum_agreed(fed_id, tree_id, real_nullifiers)
            .await?;
        agreed
            .into_iter()
            .map(|opt| {
                opt.ok_or_else(|| {
                    WalletError::InvalidResponse(
                        "checkstate failed to reach >= M distinct guardian quorum agreement".into(),
                    )
                })
            })
            .collect()
    }

    /// Deterministically restore all unspent seed-derived notes for `fed_id` using padded,
    /// shuffled `/v1/restore` batches (multiples of 64) queried across `>= (N - M + 1)` distinct
    /// guardians and unioned per window, and quorum-verified `/v1/checkstate` batches (multiples
    /// of 32), skipping corrupt/unverifiable hints cleanly (M7/H9) and strictly advancing
    /// monotonic HD counters (`max + 1 + 16`)!
    pub async fn restore_federation(
        &mut self,
        fed_id: &Hash32,
        gap_limit: u32,
    ) -> WalletResult<RestoreSummary> {
        let info = self.sync_federation(fed_id).await?;
        let client = self.client_for(fed_id)?;
        let num_guardians = client.urls().len();
        let threshold = info.custody.threshold as usize;
        let min_restore_guardians = if num_guardians == 1 {
            1
        } else {
            (info.custody.guardians_total as usize)
                .saturating_sub(threshold)
                .saturating_add(1)
                .max(1)
        };

        let mut tree_ids: Vec<u32> = info.trees.retired_trees.iter().map(|t| t.tree_id).collect();
        if !tree_ids.contains(&info.trees.active_tree_id) {
            tree_ids.push(info.trees.active_tree_id);
        }
        tree_ids.sort_unstable();

        let mut existing_cms: BTreeSet<(u32, u32)> = self
            .data
            .notes
            .iter()
            .filter(|n| n.fed_id == *fed_id)
            .map(|n| (n.tree_id, n.leaf_index))
            .collect();
        let mut existing_sent_leaves: BTreeSet<(u32, u32)> = self
            .data
            .sent_tokens
            .values()
            .filter(|s| s.fed_id == *fed_id)
            .map(|s| (s.tree_id, s.leaf_index))
            .collect();
        let gateway_url = self
            .federation_rec(fed_id)
            .ok()
            .and_then(|r| r.guardian_urls.first())
            .cloned()
            .unwrap_or_default();
        let fed_hex = hex::encode(fed_id);

        let mut total_hints_found = 0usize;
        let mut unspent_notes_restored = 0usize;
        let mut restored_balance_grains = 0u64;
        let mut unclaimed_sent_tokens_restored = 0usize;
        let mut unclaimed_sent_grains = 0u64;
        let mut next_counters = BTreeMap::new();

        for &tree_id in &tree_ids {
            let mut verified_buckets: BTreeMap<u32, MerkleSubtreeResponse> = BTreeMap::new();
            let mut tree_known_root: Option<VerifiedMerkleRoot> = None;

            // Pass 1: Owned notes (`DOMAIN_SECRET` / `derive_note_secret`) -> `self.data.notes`.
            let (owned_candidates, max_discovered_counter, owned_hints_found) =
                scan_restore_hints_for_tree(
                    &client,
                    fed_id,
                    tree_id,
                    gap_limit,
                    num_guardians,
                    threshold,
                    min_restore_guardians,
                    |c| derive_note_secret(&self.master_seed, fed_id, tree_id, c),
                )
                .await?;
            total_hints_found += owned_hints_found;

            if let Some(max_c) = max_discovered_counter {
                let next_c = self.data.counters.record_restored_max(
                    fed_id,
                    tree_id,
                    max_c,
                    MonotonicCounterTracker::RESTORE_SAFETY_MARGIN,
                )?;
                let rkey = WalletData::reserved_receive_key(fed_id, tree_id);
                if let Some(reserved) = self.data.reserved_receive_counters.get_mut(&rkey) {
                    reserved.retain(|&c| c > max_c);
                    if reserved.is_empty() {
                        self.data.reserved_receive_counters.remove(&rkey);
                    }
                }
                next_counters.insert(tree_id, next_c);
            } else {
                next_counters.insert(tree_id, self.data.counters.peek(fed_id, tree_id));
            }

            if !owned_candidates.is_empty() {
                let nfs: Vec<Hash32> = owned_candidates.iter().map(|c| c.nullifier).collect();
                let states = self.checkstate_quorum_agreed(fed_id, tree_id, &nfs).await?;

                for (cand, nf_state) in owned_candidates.into_iter().zip(states) {
                    // H9: Only skip a recovered candidate when >= M guardians agree it is
                    // Spent/Pruned/Pending (a single lying guardian cannot hide unspent notes!).
                    if matches!(
                        nf_state,
                        Some(
                            NullifierState::Spent
                                | NullifierState::Pruned
                                | NullifierState::Pending
                        )
                    ) {
                        continue;
                    }
                    if existing_cms.contains(&(tree_id, cand.leaf_index)) {
                        continue;
                    }
                    let Ok(cm) = compute_commitment(
                        fed_id,
                        tree_id,
                        cand.amount,
                        &cand.lock_hash,
                        &compute_note_id(&cand.secret),
                    ) else {
                        eprintln!(
                            "[scruple-cash] warning: skipping invalid restored hint commitment at tree {tree_id} leaf {}",
                            cand.leaf_index
                        );
                        continue;
                    };
                    // M7: Skip/warn on a single corrupt or unverifiable candidate hint instead of
                    // aborting the entire restore!
                    let bucket_index = cand.leaf_index / SUBTREE_BUCKET_SIZE;
                    let cached_extract = verified_buckets.get(&bucket_index).and_then(|sub| {
                        extract_verified_subtree_path(sub, cand.leaf_index, &cm)
                            .ok()
                            .map(|p| (p, sub.anchor_root))
                    });
                    let (path, root) = match cached_extract {
                        Some(pr) => pr,
                        None => match self
                            .fetch_verified_subtree_path_inner(
                                fed_id,
                                tree_id,
                                cand.leaf_index,
                                &cm,
                                None,
                                tree_known_root.as_ref(),
                            )
                            .await
                        {
                            Ok((p, r, sub, rresp)) => {
                                verified_buckets.insert(bucket_index, sub);
                                tree_known_root = Some(rresp);
                                (p, r)
                            }
                            Err(err) => {
                                eprintln!(
                                    "[scruple-cash] warning: skipping unverifiable restored hint at tree {tree_id} leaf {}: {err}",
                                    cand.leaf_index
                                );
                                continue;
                            }
                        },
                    };
                    existing_cms.insert((tree_id, cand.leaf_index));
                    let _ = self.insert_unspent_note_if_absent(
                        *fed_id,
                        tree_id,
                        cand.leaf_index,
                        cand.amount,
                        cand.lock_hash,
                        cand.secret,
                        Some(cand.counter),
                        path,
                        root,
                    );
                    unspent_notes_restored += 1;
                    restored_balance_grains = restored_balance_grains.saturating_add(cand.amount);
                }
            }

            // Pass 2: Outgoing sent tokens (`DOMAIN_SEND_SECRET` / `derive_send_note_secret`) ->
            // `self.data.sent_tokens` (NEVER `self.data.notes` as auto-spendable `Unspent`!).
            let (send_candidates, max_send_counter, send_hints_found) =
                scan_restore_hints_for_tree(
                    &client,
                    fed_id,
                    tree_id,
                    gap_limit,
                    num_guardians,
                    threshold,
                    min_restore_guardians,
                    |c| derive_send_note_secret(&self.master_seed, fed_id, tree_id, c),
                )
                .await?;
            total_hints_found += send_hints_found;

            if let Some(max_sc) = max_send_counter {
                let _ = self.data.send_counters.record_restored_max(
                    fed_id,
                    tree_id,
                    max_sc,
                    MonotonicCounterTracker::RESTORE_SAFETY_MARGIN,
                )?;
            }

            if !send_candidates.is_empty() {
                let send_nfs: Vec<Hash32> = send_candidates.iter().map(|c| c.nullifier).collect();
                let send_states = self
                    .checkstate_quorum_agreed(fed_id, tree_id, &send_nfs)
                    .await?;

                for (cand, nf_state) in send_candidates.into_iter().zip(send_states) {
                    if matches!(
                        nf_state,
                        Some(
                            NullifierState::Spent
                                | NullifierState::Pruned
                                | NullifierState::Pending
                        )
                    ) {
                        continue;
                    }
                    // Only restore unconditional bearer outgoing notes into the reclaimable outbox
                    // (locked notes require the full LockDescriptor preimage to spend).
                    if cand.lock_hash != BEARER_LOCK_HASH {
                        continue;
                    }
                    if existing_sent_leaves.contains(&(tree_id, cand.leaf_index)) {
                        continue;
                    }
                    let Ok(cm) = compute_commitment(
                        fed_id,
                        tree_id,
                        cand.amount,
                        &cand.lock_hash,
                        &compute_note_id(&cand.secret),
                    ) else {
                        eprintln!(
                            "[scruple-cash] warning: skipping invalid restored sent-token hint commitment at tree {tree_id} leaf {}",
                            cand.leaf_index
                        );
                        continue;
                    };
                    let bucket_index = cand.leaf_index / SUBTREE_BUCKET_SIZE;
                    let cached_ok = verified_buckets
                        .get(&bucket_index)
                        .and_then(|sub| {
                            extract_verified_subtree_path(sub, cand.leaf_index, &cm).ok()
                        })
                        .is_some();
                    if !cached_ok {
                        match self
                            .fetch_verified_subtree_path_inner(
                                fed_id,
                                tree_id,
                                cand.leaf_index,
                                &cm,
                                None,
                                tree_known_root.as_ref(),
                            )
                            .await
                        {
                            Ok((_, _, sub, rresp)) => {
                                verified_buckets.insert(bucket_index, sub);
                                tree_known_root = Some(rresp);
                            }
                            Err(err) => {
                                eprintln!(
                                    "[scruple-cash] warning: skipping unverifiable restored sent-token hint at tree {tree_id} leaf {}: {err}",
                                    cand.leaf_index
                                );
                                continue;
                            }
                        }
                    }

                    let token_v1 = TokenV1 {
                        version: TOKEN_VERSION_V1,
                        suite_id: info.suite_id,
                        fed_id: *fed_id,
                        gateway_url: gateway_url.clone(),
                        memo: String::new(),
                        notes: vec![CompactNote {
                            tree_id,
                            leaf_index: cand.leaf_index,
                            amount: cand.amount,
                            secret: cand.secret,
                            lock_desc: None,
                        }],
                    };
                    let Ok(token) = token_v1.encode_string() else {
                        eprintln!(
                            "[scruple-cash] warning: skipping unencodable restored sent token at tree {tree_id} leaf {}",
                            cand.leaf_index
                        );
                        continue;
                    };

                    let sent_id = format!(
                        "restored_send_{}_{}_{}",
                        &fed_hex[..16],
                        tree_id,
                        cand.leaf_index
                    );
                    let created_unix = current_unix_secs(info.epoch_timestamp);
                    self.data.sent_tokens.insert(
                        sent_id.clone(),
                        SentTokenRecord {
                            id: sent_id,
                            fed_id: *fed_id,
                            tree_id,
                            leaf_index: cand.leaf_index,
                            amount_grains: cand.amount,
                            fee_grains: 0,
                            memo: String::new(),
                            token,
                            nullifier: cand.nullifier,
                            created_unix,
                            state: SentTokenState::Unclaimed,
                            send_counter: Some(cand.counter),
                            has_lock_descriptor: false,
                        },
                    );
                    existing_sent_leaves.insert((tree_id, cand.leaf_index));
                    unclaimed_sent_tokens_restored += 1;
                    unclaimed_sent_grains = unclaimed_sent_grains.saturating_add(cand.amount);
                }
            }
        }

        // Advance `mint_claim_counters` past the restored note-counter floor so subsequent
        // `mint_quote()` calls on a restored wallet never reset to index 0 and reuse/link
        // pre-restore SQIsign `claim_pubkey`s.
        let restored_claim_floor = next_counters
            .values()
            .copied()
            .fold(0u32, u32::saturating_add);
        if restored_claim_floor > 0 {
            let entry = self
                .data
                .mint_claim_counters
                .entry(fed_hex.clone())
                .or_insert(0);
            if *entry < restored_claim_floor {
                *entry = restored_claim_floor;
            }
        }

        self.save()?;
        Ok(RestoreSummary {
            federation_id: fed_hex,
            trees_scanned: tree_ids,
            total_hints_found,
            unspent_notes_restored,
            restored_balance_grains,
            unclaimed_sent_tokens_restored,
            unclaimed_sent_grains,
            next_counters,
        })
    }

    /// Refresh local unspent note states against the federation via quorum-verified padded
    /// `/v1/checkstate`, marking a local note `Spent` ONLY when `>= M` distinct guardians agree
    /// on `Spent` or `Pruned` (H9).
    pub async fn sync_note_states(&mut self, fed_id: &Hash32) -> WalletResult<usize> {
        let mut by_tree: BTreeMap<u32, Vec<(usize, Hash32)>> = BTreeMap::new();
        for (idx, n) in self.data.notes.iter().enumerate() {
            if n.fed_id == *fed_id && n.state == WalletNoteState::Unspent {
                let nf = n.nullifier()?;
                by_tree.entry(n.tree_id).or_default().push((idx, nf));
            }
        }
        let mut marked_spent = 0usize;
        for (tree_id, items) in by_tree {
            let nfs: Vec<Hash32> = items.iter().map(|(_, nf)| *nf).collect();
            let states = self.checkstate_quorum_agreed(fed_id, tree_id, &nfs).await?;
            for ((note_idx, _), st) in items.into_iter().zip(states) {
                if matches!(st, Some(NullifierState::Spent | NullifierState::Pruned)) {
                    self.data.notes[note_idx].state = WalletNoteState::Spent;
                    marked_spent += 1;
                }
            }
        }
        if marked_spent > 0 {
            self.save()?;
        }
        Ok(marked_spent)
    }

    /// Automatically migrate unspent notes in `RETIRED` trees into `active_tree_id` via cross-tree
    /// STARK `/v1/swap` per SIP-0002 §5.3, sorting descending and batching large + small notes so
    /// dust notes piggyback cleanly above `swap_fee_grains` (M12).
    pub async fn migrate_retired_notes(&mut self, fed_id: &Hash32) -> WalletResult<usize> {
        let (info, _synced_root) = self.sync_notes_and_federation(fed_id).await?;
        let active_tree_id = info.trees.active_tree_id;
        let retired_ids: BTreeSet<u32> = info
            .trees
            .retired_trees
            .iter()
            .map(|t| t.tree_id)
            .filter(|&tid| tid != active_tree_id)
            .collect();
        let swap_fee = info.fees.swap_fee_grains;
        validate_swap_fee(swap_fee)?;

        let mut migrated_count = 0usize;
        for &in_tree_id in &retired_ids {
            loop {
                let mut pool: Vec<WalletNote> = self
                    .data
                    .notes
                    .iter()
                    .filter(|n| {
                        n.fed_id == *fed_id
                            && n.tree_id == in_tree_id
                            && n.state == WalletNoteState::Unspent
                            && n.lock_hash == BEARER_LOCK_HASH
                    })
                    .cloned()
                    .collect();
                if pool.is_empty() {
                    break;
                }
                // M12: Sort descending by amount; take largest note first and pack smallest notes
                // alongside it (up to MAX_SWAP_INPUTS = 4) so dust notes get swept cleanly!
                pool.sort_by_key(|n| std::cmp::Reverse(n.amount));
                let mut batch = Vec::with_capacity(MAX_SWAP_INPUTS);
                batch.push(pool.remove(0));
                while batch.len() < MAX_SWAP_INPUTS && !pool.is_empty() {
                    // Take from the smallest end so dust notes ride with larger notes.
                    batch.push(pool.pop().unwrap());
                }

                let total_in: u64 = batch.iter().map(|n| n.amount).sum();
                if total_in <= swap_fee {
                    // Even the largest remaining notes combined cannot cover `swap_fee_grains`.
                    break;
                }
                let out_amount = total_in - swap_fee;
                let (input_witnesses, nullifiers, in_lock_hashes, anchor_root) = self
                    .prepare_input_witnesses(fed_id, in_tree_id, &batch)
                    .await?;

                let counter = self.data.counters.allocate_next(fed_id, active_tree_id)?;
                self.save()?;
                let derived = self.derive_hd_output(fed_id, active_tree_id, counter, out_amount)?;

                let request_id = random_request_id("migrate");
                let recovery_hints = vec![derived.recovery_hint];
                let bind_digest = compute_swap_bind_digest(&request_id, &recovery_hints);

                let swap_req = prove_and_build_swap(
                    *fed_id,
                    request_id.clone(),
                    in_tree_id,
                    active_tree_id,
                    anchor_root,
                    nullifiers,
                    vec![derived.commitment],
                    in_lock_hashes,
                    swap_fee,
                    bind_digest,
                    input_witnesses,
                    vec![OutputNoteWitness {
                        out_note_id: derived.note_id,
                        out_amount,
                        out_lock_hash: BEARER_LOCK_HASH,
                    }],
                    Vec::new(),
                    recovery_hints,
                )
                .await?;
                let (swap_resp, swap_guardian) = self
                    .client_for(fed_id)?
                    .swap_with_guardian(&swap_req)
                    .await?;
                let swap_known_root = verify_swap_response_and_root(
                    &info,
                    &swap_resp,
                    1,
                    &request_id,
                    active_tree_id,
                )?;

                let leaf_idx = *swap_resp.leaf_indices.first().ok_or_else(|| {
                    WalletError::InvalidResponse("migrate swap response missing leaf_index".into())
                })?;
                let (path, root, _, _) = self
                    .fetch_verified_subtree_path_inner(
                        fed_id,
                        active_tree_id,
                        leaf_idx,
                        &derived.commitment,
                        Some(swap_guardian),
                        swap_known_root.as_ref(),
                    )
                    .await?;

                let spent_ids: Vec<String> = batch.iter().map(|n| n.id.clone()).collect();
                self.set_notes_state(&spent_ids, WalletNoteState::Spent);
                let _ = self.insert_unspent_note_if_absent(
                    *fed_id,
                    active_tree_id,
                    leaf_idx,
                    out_amount,
                    BEARER_LOCK_HASH,
                    *derived.secret,
                    Some(counter),
                    path,
                    root,
                );
                self.save()?;
                migrated_count += batch.len();
            }
        }
        Ok(migrated_count)
    }

    // -----------------------------------------------------------------------
    // Post-Quantum BLAKE3 + SQIsign HTLC Helpers (§7.1)
    // -----------------------------------------------------------------------

    /// Generate a fresh HTLC invoice `(preimage, htlc_digest, receiver_pk)` and persist the
    /// preimage locally so the wallet can claim incoming HTLC notes.
    pub fn htlc_create_invoice(
        &mut self,
        amount_grains: u64,
    ) -> WalletResult<(HtlcInvoice, Hash32)> {
        self.htlc_create_invoice_inner(None, amount_grains)
    }

    /// Generate a fresh HTLC invoice bound to a specific `fed_id` (enforced on claim per C8).
    pub fn htlc_create_invoice_for_federation(
        &mut self,
        fed_id: &Hash32,
        amount_grains: u64,
    ) -> WalletResult<(HtlcInvoice, Hash32)> {
        self.htlc_create_invoice_inner(Some(hex::encode(fed_id)), amount_grains)
    }

    fn htlc_create_invoice_inner(
        &mut self,
        fed_id: Option<String>,
        amount_grains: u64,
    ) -> WalletResult<(HtlcInvoice, Hash32)> {
        if amount_grains == 0 {
            return Err(WalletError::InvalidArgument(
                "HTLC invoice amount must be >= 1 grain".into(),
            ));
        }
        let mut preimage = [0u8; 32];
        OsRng.fill_bytes(&mut preimage);
        let htlc_digest = compute_htlc_digest(&preimage);
        let receiver_pk = self.sqisign_pubkey();

        self.data.htlc_secrets.insert(
            hex::encode(htlc_digest),
            HtlcSecretRecord {
                htlc_digest,
                preimage,
                amount_grains,
                fed_id,
            },
        );
        self.save()?;

        let invoice = HtlcInvoice {
            amount_grains,
            htlc_digest_hex: hex::encode(htlc_digest),
            receiver_pk_hex: hex::encode(receiver_pk),
        };
        Ok((invoice, preimage))
    }

    async fn prepare_htlc_lock_context(
        &mut self,
        fed_id: &Hash32,
        amount_grains: u64,
        locktime_offset_secs: u64,
        memo: &str,
        required_tag: u8,
    ) -> WalletResult<(FederationInfo, VerifiedMerkleRoot, u64, [u8; PK_LEN])> {
        if locktime_offset_secs == 0 {
            return Err(WalletError::InvalidArgument(
                "HTLC locktime_offset_secs must be > 0 to prevent permanent lockup".into(),
            ));
        }
        let _ = self.validate_send_token_fields(fed_id, amount_grains, memo)?;
        let (info, root_resp) = self.sync_notes_and_federation(fed_id).await?;
        if !info.supports_lock_tag(required_tag) {
            return Err(WalletError::Htlc(format!(
                "federation {} does not advertise support for lock tag 0x{required_tag:02x} (supported: {:?}); refusing to lock funds",
                hex::encode(fed_id),
                info.effective_supported_lock_tags()
            )));
        }
        let attested_ts = self.attested_epoch_timestamp(fed_id)?;
        let locktime = attested_ts
            .checked_add(locktime_offset_secs)
            .ok_or_else(|| WalletError::InvalidArgument("HTLC locktime overflow".into()))?;
        let refund_pk = self.sqisign_pubkey();
        Ok((info, root_resp, locktime, refund_pk))
    }

    /// Create a post-quantum BLAKE3 + SQIsign HTLC note on `fed_id` locked to
    /// `(htlc_digest, receiver_pk, locktime = attested_epoch_timestamp + locktime_offset_secs, refund_pk = self.sqisign_pubkey())`.
    /// Rejects `locktime_offset_secs == 0` to prevent accidental permanent lockup (C9).
    pub async fn htlc_create_note(
        &mut self,
        fed_id: &Hash32,
        amount_grains: u64,
        htlc_digest: Hash32,
        receiver_pk: [u8; PK_LEN],
        locktime_offset_secs: u64,
        memo: &str,
    ) -> WalletResult<(SendResult, HtlcLock)> {
        let (info, root_resp, locktime, refund_pk) = self
            .prepare_htlc_lock_context(
                fed_id,
                amount_grains,
                locktime_offset_secs,
                memo,
                LOCK_TAG_HTLC,
            )
            .await?;
        let htlc_lock = HtlcLock {
            htlc_digest,
            receiver_pk,
            locktime,
            refund_pk,
        };
        let send_res = self
            .send_with_lock_secret_and_sync(
                fed_id,
                amount_grains,
                memo,
                Some(LockDescriptor::Htlc(htlc_lock.clone())),
                None,
                Some((info, root_resp)),
            )
            .await?;
        Ok((send_res, htlc_lock))
    }

    /// Create a Lightning-compatible SHA-256 HTLC note (tag `0x03`) on `fed_id` locked to
    /// `(payment_hash, receiver_pk, locktime = attested_epoch_timestamp + locktime_offset_secs, refund_pk = self.sqisign_pubkey())`.
    ///
    /// Rejects `locktime_offset_secs == 0` (C9) and verifies that the federation's quorum-verified
    /// `/v1/info` advertises support for `LOCK_TAG_HTLC_SHA256` (`0x03`) before locking funds.
    ///
    /// **Note for Lightning hold-invoice sellers (SIP-0002 §7.3):** This method intentionally does
    /// not require `FederationInfo::htlc_preimage_disclosure`, since submarine-swap payers and
    /// invoice-generating sellers do not need the mint to disclose the preimage. Callers who rely
    /// on learning the preimage from `/v1/checkstate` after the receiver claims (such as hold-invoice
    /// sellers) MUST check `FederationInfo::htlc_preimage_disclosure == true` via quorum `/v1/info`
    /// before locking funds.
    pub async fn htlc_create_sha256_note(
        &mut self,
        fed_id: &Hash32,
        amount_grains: u64,
        payment_hash: Hash32,
        receiver_pk: [u8; PK_LEN],
        locktime_offset_secs: u64,
        memo: &str,
    ) -> WalletResult<(SendResult, HtlcSha256Lock)> {
        let (info, root_resp, locktime, refund_pk) = self
            .prepare_htlc_lock_context(
                fed_id,
                amount_grains,
                locktime_offset_secs,
                memo,
                LOCK_TAG_HTLC_SHA256,
            )
            .await?;
        let htlc_lock = HtlcSha256Lock {
            htlc_digest: payment_hash,
            receiver_pk,
            locktime,
            refund_pk,
        };
        let send_res = self
            .send_with_lock_secret_and_sync(
                fed_id,
                amount_grains,
                memo,
                Some(LockDescriptor::HtlcSha256(htlc_lock.clone())),
                None,
                Some((info, root_resp)),
            )
            .await?;
        Ok((send_res, htlc_lock))
    }

    /// Query a joined federation via privacy-padded `/v1/checkstate` (SIP-0002 §6.5 & §8.5) to
    /// check whether an HTLC `scashA...` note (`0x02` BLAKE3 or `0x03` SHA-256) has been claimed
    /// and, if so, return its cryptographically verified 32-byte preimage.
    ///
    /// Because valid preimages are self-authenticating against the token's `htlc_digest`, a
    /// single honest guardian returning a matching preimage suffices (no quorum required). Any
    /// guardian returning a mismatched preimage or malformed response is rejected locally.
    pub async fn htlc_check_preimage(&self, token_str: &str) -> WalletResult<HtlcPreimageStatus> {
        let tok = TokenV1::decode_string(token_str.trim())?;
        if tok.notes.len() != 1 {
            return Err(WalletError::InvalidArgument(format!(
                "HTLC preimage lookup requires a single-note HTLC token (got {} notes)",
                tok.notes.len()
            )));
        }
        let note = &tok.notes[0];
        let lock_bytes = note.lock_desc.as_deref().ok_or_else(|| {
            WalletError::InvalidArgument("token note has no lock descriptor (bearer note)".into())
        })?;
        let lock_desc = LockDescriptor::from_bytes(lock_bytes)?;
        if !matches!(
            lock_desc,
            LockDescriptor::Htlc(_) | LockDescriptor::HtlcSha256(_)
        ) {
            return Err(WalletError::InvalidArgument(
                "token note is not locked with an HTLC (0x02 or 0x03)".into(),
            ));
        }

        let lock_hash = lock_desc.lock_hash();
        let note_id = compute_note_id(&note.secret);
        let cm = compute_commitment(&tok.fed_id, note.tree_id, note.amount, &lock_hash, &note_id)?;
        let nf = compute_nullifier(&tok.fed_id, note.tree_id, &cm, &note.secret);

        let client = self.client_for(&tok.fed_id)?;
        let threshold = self.federation_threshold(&tok.fed_id)?;
        let num_guardians = client.urls().len();

        if num_guardians == 1 {
            let (padded, real_positions) = build_padded_checkstate_batch(&[nf]);
            let padded_len = padded.len();
            let pos = real_positions[0];
            let resp = client
                .check_state_at(
                    &CheckStateRequest {
                        tree_id: note.tree_id,
                        nullifiers: padded,
                    },
                    0,
                )
                .await?;
            let (st, preimage) =
                extract_htlc_checkstate_entry(&resp, padded_len, pos, &lock_desc, "guardian 0")?;
            if let Some(preimage) = preimage {
                return Ok(HtlcPreimageStatus::Claimed { preimage });
            }
            return Ok(match st {
                NullifierState::Unspent => HtlcPreimageStatus::Unspent,
                NullifierState::Pending => HtlcPreimageStatus::Pending,
                NullifierState::Spent => HtlcPreimageStatus::SpentWithoutPreimage,
                NullifierState::Pruned => HtlcPreimageStatus::Pruned,
            });
        }

        // Independent freshly-shuffled decoy batch per guardian (§8.5).
        let mut set = spawn_guardian_fanout(&client, |c, idx| {
            let (padded, real_positions) = build_padded_checkstate_batch(&[nf]);
            let padded_len = padded.len();
            let pos = real_positions[0];
            let tree_id = note.tree_id;
            let lock_desc = lock_desc.clone();
            async move {
                let resp = c
                    .check_state_at(
                        &CheckStateRequest {
                            tree_id,
                            nullifiers: padded,
                        },
                        idx,
                    )
                    .await?;
                extract_htlc_checkstate_entry(
                    &resp,
                    padded_len,
                    pos,
                    &lock_desc,
                    &format!("guardian {idx}"),
                )
            }
        });

        let mut counts = [0usize; 4];
        let mut responded = 0usize;
        let mut last_err: Option<WalletError> = None;
        let mut spent_quorum_deadline: Option<Instant> = None;

        loop {
            let next = if let Some(deadline) = spent_quorum_deadline {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, set.join_next()).await {
                    Ok(item) => item,
                    Err(_) => break,
                }
            } else {
                set.join_next().await
            };
            let Some(joined) = next else {
                break;
            };
            match joined {
                Ok(Ok((_, Some(preimage)))) => {
                    // Cryptographically self-authenticating: one honest guardian suffices.
                    return Ok(HtlcPreimageStatus::Claimed { preimage });
                }
                Ok(Ok((st, None))) => {
                    responded += 1;
                    let slot = match st {
                        NullifierState::Unspent => 0,
                        NullifierState::Pending => 1,
                        NullifierState::Spent => 2,
                        NullifierState::Pruned => 3,
                    };
                    counts[slot] += 1;
                    if counts[0] >= threshold || counts[1] >= threshold || counts[3] >= threshold {
                        break;
                    }
                    if (counts[2] >= threshold || (counts[2] + counts[3]) >= threshold)
                        && spent_quorum_deadline.is_none()
                    {
                        // During rolling upgrades, wait briefly for remaining guardians in case
                        // an upgraded guardian discloses the preimage.
                        spent_quorum_deadline = Some(Instant::now() + Duration::from_secs(2));
                    }
                }
                Ok(Err(e)) => {
                    last_err = Some(e);
                }
                Err(e) => {
                    last_err = Some(WalletError::Transport(format!(
                        "checkstate task join error: {e}"
                    )));
                }
            }
        }

        if responded < threshold {
            return Err(last_err.unwrap_or_else(|| {
                WalletError::Transport(format!(
                    "insufficient guardians responded to /v1/checkstate ({responded} < threshold {threshold})"
                ))
            }));
        }

        if counts[0] >= threshold {
            Ok(HtlcPreimageStatus::Unspent)
        } else if counts[1] >= threshold {
            Ok(HtlcPreimageStatus::Pending)
        } else if counts[2] >= threshold {
            Ok(HtlcPreimageStatus::SpentWithoutPreimage)
        } else if counts[3] >= threshold {
            Ok(HtlcPreimageStatus::Pruned)
        } else if (counts[2] + counts[3]) >= threshold {
            Ok(HtlcPreimageStatus::SpentWithoutPreimage)
        } else {
            Err(WalletError::InvalidResponse(
                "checkstate failed to reach >= M distinct guardian quorum agreement".into(),
            ))
        }
    }

    /// Convenience wrapper around [`Self::htlc_check_preimage`] for an outgoing HTLC note tracked
    /// in the wallet's `sent_tokens` outbox by its local `sent_id`.
    pub async fn htlc_check_sent_preimage(
        &self,
        sent_id: &str,
    ) -> WalletResult<HtlcPreimageStatus> {
        let rec = self.data.sent_tokens.get(sent_id).ok_or_else(|| {
            WalletError::InvalidArgument(format!("unknown sent token id '{sent_id}'"))
        })?;
        self.htlc_check_preimage(&rec.token).await
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    fn has_allocated_mint_counter(&self, quote_id: &str) -> bool {
        self.data
            .pending_mint_quotes
            .get(quote_id)
            .and_then(|r| r.allocated_counter)
            .is_some()
    }

    fn derive_hd_output(
        &self,
        fed_id: &Hash32,
        tree_id: u32,
        counter: u32,
        amount: u64,
    ) -> WalletResult<DerivedHdOutput> {
        derive_hd_output(&self.master_seed, fed_id, tree_id, counter, amount)
    }

    fn find_note(&self, fed_id: &Hash32, tree_id: u32, leaf_index: u32) -> Option<&WalletNote> {
        self.data
            .notes
            .iter()
            .find(|n| n.fed_id == *fed_id && n.tree_id == tree_id && n.leaf_index == leaf_index)
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_unspent_note_if_absent(
        &mut self,
        fed_id: Hash32,
        tree_id: u32,
        leaf_index: u32,
        amount: u64,
        lock_hash: Hash32,
        secret: Hash32,
        hd_counter: Option<u32>,
        path: MerklePath,
        anchor_root: Hash32,
    ) -> (WalletNote, bool) {
        if let Some(existing) = self.find_note(&fed_id, tree_id, leaf_index) {
            return (existing.clone(), false);
        }
        let note = WalletNote {
            id: self.data.allocate_local_id("note"),
            fed_id,
            tree_id,
            leaf_index,
            amount,
            lock_hash,
            lock_desc: None,
            secret,
            hd_counter,
            state: WalletNoteState::Unspent,
            cached_path: Some(path),
            cached_anchor_root: Some(anchor_root),
        };
        self.data.notes.push(note.clone());
        (note, true)
    }

    fn set_notes_state(&mut self, note_ids: &[String], new_state: WalletNoteState) {
        let id_set: BTreeSet<&str> = note_ids.iter().map(String::as_str).collect();
        for n in &mut self.data.notes {
            if id_set.contains(n.id.as_str()) {
                n.state = new_state.clone();
            }
        }
    }

    fn load_notes_by_ids(
        &self,
        note_ids: &[String],
        context: &str,
    ) -> WalletResult<Vec<WalletNote>> {
        let mut selected = Vec::with_capacity(note_ids.len());
        for id in note_ids {
            let note = self
                .data
                .notes
                .iter()
                .find(|n| n.id == *id)
                .cloned()
                .ok_or_else(|| {
                    WalletError::Storage(format!("missing input note {id} for {context}"))
                })?;
            selected.push(note);
        }
        Ok(selected)
    }

    async fn verify_pending_outputs(
        &mut self,
        outputs: &[PendingOutputNote],
        leaf_indices: &[u32],
    ) -> WalletResult<Vec<(PendingOutputNote, u32, MerklePath, Hash32)>> {
        let mut verified = Vec::with_capacity(outputs.len());
        let mut bucket_cache: BTreeMap<
            (Hash32, u32, u32),
            (MerkleSubtreeResponse, VerifiedMerkleRoot),
        > = BTreeMap::new();
        for (pending, &leaf_idx) in outputs.iter().zip(leaf_indices.iter()) {
            let cm = compute_commitment(
                &pending.fed_id,
                pending.tree_id,
                pending.amount,
                &pending.lock_hash,
                &compute_note_id(&pending.secret),
            )?;
            let bucket_key = (
                pending.fed_id,
                pending.tree_id,
                leaf_idx / SUBTREE_BUCKET_SIZE,
            );
            let (path, root) = if let Some((sub, _)) = bucket_cache.get(&bucket_key) {
                match extract_verified_subtree_path(sub, leaf_idx, &cm) {
                    Ok(p) => (p, sub.anchor_root),
                    Err(_) => {
                        let (p, r, fresh_sub, fresh_root) = self
                            .fetch_verified_subtree_path_inner(
                                &pending.fed_id,
                                pending.tree_id,
                                leaf_idx,
                                &cm,
                                None,
                                None,
                            )
                            .await?;
                        bucket_cache.insert(bucket_key, (fresh_sub, fresh_root));
                        (p, r)
                    }
                }
            } else {
                let (p, r, fresh_sub, fresh_root) = self
                    .fetch_verified_subtree_path_inner(
                        &pending.fed_id,
                        pending.tree_id,
                        leaf_idx,
                        &cm,
                        None,
                        None,
                    )
                    .await?;
                bucket_cache.insert(bucket_key, (fresh_sub, fresh_root));
                (p, r)
            };
            verified.push((pending.clone(), leaf_idx, path, root));
        }
        Ok(verified)
    }

    fn commit_verified_pending_outputs(
        &mut self,
        verified: Vec<(PendingOutputNote, u32, MerklePath, Hash32)>,
    ) {
        for (pending, leaf_idx, path, root) in verified {
            let _ = self.insert_unspent_note_if_absent(
                pending.fed_id,
                pending.tree_id,
                leaf_idx,
                pending.amount,
                pending.lock_hash,
                pending.secret,
                Some(pending.hd_counter),
                path,
                root,
            );
        }
    }

    fn select_unspent_bearer_notes(
        &self,
        fed_id: &Hash32,
        target_grains: u64,
        info: &FederationInfo,
    ) -> WalletResult<Vec<WalletNote>> {
        let mut by_tree: BTreeMap<u32, Vec<WalletNote>> = BTreeMap::new();
        for n in &self.data.notes {
            if n.fed_id == *fed_id
                && n.state == WalletNoteState::Unspent
                && n.lock_hash == BEARER_LOCK_HASH
            {
                by_tree.entry(n.tree_id).or_default().push(n.clone());
            }
        }

        let mut tree_order: Vec<u32> = info.trees.retired_trees.iter().map(|t| t.tree_id).collect();
        tree_order.push(info.trees.active_tree_id);
        for &tid in by_tree.keys() {
            if !tree_order.contains(&tid) {
                tree_order.push(tid);
            }
        }

        let mut total_available = 0u64;
        for tid in tree_order {
            let Some(mut notes) = by_tree.remove(&tid) else {
                continue;
            };
            let tree_sum: u64 = notes
                .iter()
                .fold(0u64, |acc, n| acc.saturating_add(n.amount));
            total_available = total_available.saturating_add(tree_sum);

            if let Some(best_single) = notes
                .iter()
                .filter(|n| n.amount >= target_grains)
                .min_by_key(|n| n.amount)
                .cloned()
            {
                return Ok(vec![best_single]);
            }

            notes.sort_by_key(|a| std::cmp::Reverse(a.amount));
            // Stay below the 2-input vs 3-input STARK cliff (128 vs 256 slots = 2x RAM & prove time):
            // when top 2 notes cover `target_grains`, prefer an exact 2-note match (0 change, zero
            // UTXO fragmentation) before falling back to largest-first.
            if notes.len() >= 2 && notes[0].amount.saturating_add(notes[1].amount) >= target_grains
            {
                let mut lo = 0usize;
                let mut hi = notes.len() - 1;
                while lo < hi {
                    match notes[lo].amount.checked_add(notes[hi].amount) {
                        Some(pair_sum) if pair_sum == target_grains => {
                            return Ok(vec![notes[lo].clone(), notes[hi].clone()]);
                        }
                        Some(pair_sum) if pair_sum < target_grains => {
                            hi -= 1;
                        }
                        _ => {
                            lo += 1;
                        }
                    }
                }
            }

            let mut chosen = Vec::new();
            let mut sum = 0u64;
            for n in notes.into_iter().take(MAX_SWAP_INPUTS) {
                sum = sum.saturating_add(n.amount);
                chosen.push(n);
                if sum >= target_grains {
                    return Ok(chosen);
                }
            }
        }

        Err(WalletError::InsufficientBalance {
            needed: target_grains,
            available: total_available,
        })
    }

    async fn prepare_input_witnesses(
        &mut self,
        fed_id: &Hash32,
        in_tree_id: u32,
        selected: &[WalletNote],
    ) -> WalletResult<(Vec<InputNoteWitness>, Vec<Hash32>, Vec<Hash32>, Hash32)> {
        self.prepare_input_witnesses_with_root(fed_id, in_tree_id, selected, None)
            .await
    }

    async fn prepare_input_witnesses_with_root(
        &mut self,
        fed_id: &Hash32,
        in_tree_id: u32,
        selected: &[WalletNote],
        known_root: Option<&VerifiedMerkleRoot>,
    ) -> WalletResult<(Vec<InputNoteWitness>, Vec<Hash32>, Vec<Hash32>, Hash32)> {
        let specs: Vec<InputNoteSpec> = selected
            .iter()
            .map(|n| InputNoteSpec {
                leaf_index: n.leaf_index,
                amount: n.amount,
                secret: n.secret,
                lock_hash: n.lock_hash,
            })
            .collect();
        self.prepare_input_witnesses_for_specs_with_context(
            fed_id, in_tree_id, &specs, known_root, None,
        )
        .await
    }

    async fn prepare_input_witnesses_for_specs_with_context(
        &mut self,
        fed_id: &Hash32,
        in_tree_id: u32,
        specs: &[InputNoteSpec],
        known_root: Option<&VerifiedMerkleRoot>,
        prefetched_subtrees: Option<&BTreeMap<u32, MerkleSubtreeResponse>>,
    ) -> WalletResult<(Vec<InputNoteWitness>, Vec<Hash32>, Vec<Hash32>, Hash32)> {
        let client = self.client_for(fed_id)?;
        let fed_key = hex::encode(fed_id);
        let info = self.federation_info(fed_id)?;
        let mut cached_subtrees = self
            .data
            .federations
            .get(&fed_key)
            .map(|r| r.cached_subtrees.clone())
            .unwrap_or_default();
        let res = prepare_input_witnesses_for_fed(
            &client,
            &info,
            &mut cached_subtrees,
            fed_id,
            in_tree_id,
            specs,
            known_root,
            prefetched_subtrees,
        )
        .await;
        if let Some(rec) = self.data.federations.get_mut(&fed_key) {
            rec.cached_subtrees = cached_subtrees;
        }
        res
    }
}

/// Shared quorum-verified, SIP-0002 §8.5 privacy-padded `/v1/checkstate` helper usable by both
/// `Wallet` and `PreparedReceiveStore`.
pub(crate) async fn checkstate_quorum_agreed_for_client(
    client: &FederationClient,
    threshold: usize,
    tree_id: u32,
    real_nullifiers: &[Hash32],
) -> WalletResult<Vec<Option<NullifierState>>> {
    if real_nullifiers.is_empty() {
        return Ok(Vec::new());
    }
    let num_guardians = client.urls().len();
    let mut results = vec![None; real_nullifiers.len()];

    let max_real_per_chunk = MAX_CHECKSTATE_BATCH - CHECKSTATE_PADDING_MULTIPLE;
    let mut offset = 0usize;
    while offset < real_nullifiers.len() {
        let end = (offset + max_real_per_chunk).min(real_nullifiers.len());
        let slice = &real_nullifiers[offset..end];

        if num_guardians == 1 {
            let (padded, real_positions) = build_padded_checkstate_batch(slice);
            let padded_len = padded.len();
            let resp = client
                .check_state_at(
                    &CheckStateRequest {
                        tree_id,
                        nullifiers: padded,
                    },
                    0,
                )
                .await?;
            if resp.states.len() != padded_len {
                return Err(WalletError::InvalidResponse(format!(
                    "checkstate returned {} states, expected {padded_len}",
                    resp.states.len()
                )));
            }
            for (local_i, &pos) in real_positions.iter().enumerate() {
                results[offset + local_i] = resp.states.get(pos).copied();
            }
        } else {
            // Independent freshly-shuffled decoy batch per guardian (§8.5).
            let mut set = spawn_guardian_fanout(client, |c, idx| {
                let (padded, real_positions) = build_padded_checkstate_batch(slice);
                let padded_len = padded.len();
                async move {
                    let resp = c
                        .check_state_at(
                            &CheckStateRequest {
                                tree_id,
                                nullifiers: padded,
                            },
                            idx,
                        )
                        .await?;
                    if resp.states.len() != padded_len {
                        return Err(WalletError::InvalidResponse(format!(
                            "guardian {idx} checkstate returned {} states, expected {padded_len}",
                            resp.states.len()
                        )));
                    }
                    Ok(real_positions
                        .into_iter()
                        .map(|pos| resp.states[pos])
                        .collect::<Vec<_>>())
                }
            });

            // Per-nullifier vote counts: [Unspent, Pending, Spent, Pruned].
            let mut counts = vec![[0usize; 4]; slice.len()];
            let mut responded = 0usize;
            let mut last_err: Option<WalletError> = None;

            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok(Ok(extracted)) => {
                        responded += 1;
                        for (i, st) in extracted.into_iter().enumerate() {
                            let slot = match st {
                                NullifierState::Unspent => 0,
                                NullifierState::Pending => 1,
                                NullifierState::Spent => 2,
                                NullifierState::Pruned => 3,
                            };
                            counts[i][slot] += 1;
                        }
                        if responded >= threshold
                            && counts.iter().all(|c| {
                                c[0] >= threshold
                                    || c[1] >= threshold
                                    || c[2] >= threshold
                                    || c[3] >= threshold
                                    || (c[2] + c[3]) >= threshold
                            })
                        {
                            break;
                        }
                    }
                    Ok(Err(e)) => {
                        last_err = Some(e);
                    }
                    Err(e) => {
                        last_err = Some(WalletError::Transport(format!(
                            "checkstate task join error: {e}"
                        )));
                    }
                }
            }

            if responded < threshold {
                return Err(last_err.unwrap_or_else(|| {
                    WalletError::Transport(format!(
                        "insufficient guardians responded to /v1/checkstate ({responded} < threshold {threshold})"
                    ))
                }));
            }

            for (local_i, c) in counts.into_iter().enumerate() {
                results[offset + local_i] = if c[0] >= threshold {
                    Some(NullifierState::Unspent)
                } else if c[1] >= threshold {
                    Some(NullifierState::Pending)
                } else if c[2] >= threshold {
                    Some(NullifierState::Spent)
                } else if c[3] >= threshold {
                    Some(NullifierState::Pruned)
                } else if c[2] + c[3] >= threshold {
                    Some(NullifierState::Spent)
                } else {
                    None
                };
            }
        }

        offset = end;
    }
    Ok(results)
}

pub(crate) async fn fetch_quorum_verified_info_for_network(
    network: Network,
    client: &FederationClient,
    expected_fed_id: Option<&Hash32>,
) -> WalletResult<FederationInfo> {
    if client.urls().len() == 1 {
        let info = client.info_at(0).await?;
        validate_single_info_for_network(network, &info, expected_fed_id)?;
        return Ok(info);
    }

    let total_guardians = client.urls().len();
    let mut set = spawn_guardian_fanout(client, |c, idx| async move { c.info_at(idx).await });
    let mut valid_infos: Vec<FederationInfo> = Vec::new();
    let mut completed = 0usize;
    let mut last_err: Option<WalletError> = None;
    while let Some(joined) = set.join_next().await {
        completed += 1;
        match joined {
            Ok(Ok(info)) => {
                if let Err(e) = validate_single_info_for_network(network, &info, expected_fed_id) {
                    last_err = Some(e);
                    continue;
                }
                valid_infos.push(info);
                let remaining = total_guardians.saturating_sub(completed);
                if let Some(chosen) =
                    try_extract_quorum_info_with_remaining(&valid_infos, remaining)
                {
                    return Ok(chosen);
                }
            }
            Ok(Err(e)) => last_err = Some(e),
            Err(e) => {
                last_err = Some(WalletError::Transport(format!("info task join error: {e}")));
            }
        }
    }

    if valid_infos.is_empty() {
        return Err(last_err.unwrap_or_else(|| {
            WalletError::Transport("all guardians failed /v1/info quorum query".into())
        }));
    }

    if let Some(chosen) = try_extract_quorum_info(&valid_infos) {
        return Ok(chosen);
    }

    let mut by_policy: BTreeMap<Hash32, Vec<&FederationInfo>> = BTreeMap::new();
    for info in &valid_infos {
        by_policy
            .entry(federation_info_quorum_digest(info, false))
            .or_default()
            .push(info);
    }

    let group = by_policy
        .into_values()
        .find(|g| g.len() >= g[0].custody.threshold as usize)
        .ok_or_else(|| {
            WalletError::InvalidResponse(
                "insufficient distinct guardians agreeing on /v1/info policy, guardian IDs, and fee schedule (< threshold M)".into(),
            )
        })?;

    let mut tree_state_counts: BTreeMap<Hash32, (usize, u32, &FederationInfo)> = BTreeMap::new();
    for &info in &group {
        let key = federation_info_quorum_digest(info, true);
        tree_state_counts
            .entry(key)
            .and_modify(|e| e.0 += 1)
            .or_insert((1, info.trees.active_tree_id, info));
    }
    let threshold = group[0].custody.threshold as usize;
    let disclosure_votes = group
        .iter()
        .filter(|info| info.htlc_preimage_disclosure)
        .count();
    let mut chosen = tree_state_counts
        .into_values()
        .max_by_key(|(count, active_tid, _)| (*count, *active_tid))
        .map(|(_, _, info)| info.clone())
        .ok_or_else(|| {
            WalletError::InvalidResponse(
                "no consistent /v1/info response matched quorum policy".into(),
            )
        })?;
    chosen.htlc_preimage_disclosure = disclosure_votes >= threshold;
    Ok(chosen)
}

pub(crate) fn validate_single_info_for_network(
    network: Network,
    info: &FederationInfo,
    expected_fed_id: Option<&Hash32>,
) -> WalletResult<()> {
    if info.network != network {
        return Err(WalletError::NetworkMismatch {
            expected: network.to_string(),
            actual: info.network.to_string(),
        });
    }
    verify_federation_info(info)?;
    if info
        .trees
        .retired_trees
        .iter()
        .any(|t| t.tree_id == info.trees.active_tree_id)
    {
        return Err(WalletError::InvalidFederation(format!(
            "invalid /v1/info: active_tree_id {} also listed in retired_trees",
            info.trees.active_tree_id
        )));
    }
    if let Some(expected) = expected_fed_id {
        if info.federation_id != *expected {
            return Err(WalletError::InvalidFederation(
                "gateway returned a different federation_id".into(),
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn fetch_verified_subtree_path_for_fed(
    client: &FederationClient,
    info: &FederationInfo,
    cached_subtrees: &mut BTreeMap<String, MerkleSubtreeResponse>,
    tree_id: u32,
    leaf_index: u32,
    expected_cm: &Hash32,
    preferred_guardian: Option<usize>,
    known_root: Option<&VerifiedMerkleRoot>,
) -> WalletResult<(
    MerklePath,
    Hash32,
    MerkleSubtreeResponse,
    VerifiedMerkleRoot,
)> {
    let bucket_index = leaf_index / SUBTREE_BUCKET_SIZE;
    let sub_key = FederationRecord::subtree_key(tree_id, bucket_index);
    let mut last_err = None;

    for attempt in 0..SUBTREE_SYNC_MAX_ATTEMPTS {
        let pref = if attempt == 0 {
            preferred_guardian
        } else {
            None
        };
        let mut root_resp = match known_root {
            Some(kr) if attempt == 0 && kr.tree_id == tree_id => kr.clone(),
            _ => {
                let r = client.merkle_root_preferring(tree_id, pref).await?;
                verify_merkle_root_checked(info, r, Some(tree_id))?
            }
        };

        let cached = cached_subtrees
            .get(&sub_key)
            .filter(|s| {
                s.anchor_root == root_resp.anchor_root && s.bucket_height == SUBTREE_BUCKET_HEIGHT
            })
            .cloned();

        let (subtree, from_cache) = match cached {
            Some(s) => (s, true),
            None => {
                let fresh = client
                    .merkle_subtree_preferring(tree_id, bucket_index, pref)
                    .await?;
                if fresh.anchor_root != root_resp.anchor_root {
                    let r = client.merkle_root_preferring(tree_id, pref).await?;
                    root_resp = verify_merkle_root_checked(info, r, Some(tree_id))?;
                }
                (fresh, false)
            }
        };

        match verify_subtree_attestation_against_verified_root(info, &subtree, &root_resp)
            .and_then(|()| extract_verified_subtree_path(&subtree, leaf_index, expected_cm))
        {
            Ok(path) => {
                if !from_cache
                    && subtree.anchor_root == root_resp.anchor_root
                    && subtree.bucket_height == SUBTREE_BUCKET_HEIGHT
                {
                    cached_subtrees.insert(sub_key.clone(), subtree.clone());
                }
                let anchor_root = subtree.anchor_root;
                return Ok((path, anchor_root, subtree, root_resp));
            }
            Err(err @ WalletError::InvalidSubtree(_)) => {
                if from_cache {
                    cached_subtrees.remove(&sub_key);
                }
                last_err = Some(err);
            }
            Err(err) => {
                if from_cache {
                    cached_subtrees.remove(&sub_key);
                }
                return Err(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        WalletError::InvalidSubtree("failed to synchronize matching Merkle subtree".into())
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_input_witnesses_for_fed(
    client: &FederationClient,
    info: &FederationInfo,
    cached_subtrees: &mut BTreeMap<String, MerkleSubtreeResponse>,
    fed_id: &Hash32,
    in_tree_id: u32,
    specs: &[InputNoteSpec],
    known_root: Option<&VerifiedMerkleRoot>,
    prefetched_subtrees: Option<&BTreeMap<u32, MerkleSubtreeResponse>>,
) -> WalletResult<(Vec<InputNoteWitness>, Vec<Hash32>, Vec<Hash32>, Hash32)> {
    let mut unique_buckets: Vec<u32> = Vec::new();
    for spec in specs {
        let b = spec.leaf_index / SUBTREE_BUCKET_SIZE;
        if !unique_buckets.contains(&b) {
            unique_buckets.push(b);
        }
    }

    let mut last_err = None;
    for attempt in 0..SUBTREE_SYNC_MAX_ATTEMPTS {
        let mut root_resp = match known_root {
            Some(kr) if attempt == 0 && kr.tree_id == in_tree_id => kr.clone(),
            _ => {
                let r = client.merkle_root(in_tree_id).await?;
                verify_merkle_root_checked(info, r, Some(in_tree_id))?
            }
        };
        let mut anchor_root = root_resp.anchor_root;

        let mut bucket_cache: BTreeMap<u32, MerkleSubtreeResponse> = BTreeMap::new();
        let mut from_disk_cache: BTreeSet<u32> = BTreeSet::new();
        let mut to_fetch: Vec<u32> = Vec::new();

        for &bucket_index in &unique_buckets {
            if attempt == 0 {
                if let Some(sub) = prefetched_subtrees
                    .and_then(|m| m.get(&bucket_index))
                    .filter(|s| s.anchor_root == anchor_root)
                {
                    bucket_cache.insert(bucket_index, sub.clone());
                    continue;
                }
            }
            let sub_key = FederationRecord::subtree_key(in_tree_id, bucket_index);
            let cached = cached_subtrees
                .get(&sub_key)
                .filter(|s| {
                    s.anchor_root == anchor_root && s.bucket_height == SUBTREE_BUCKET_HEIGHT
                })
                .cloned();
            match cached {
                Some(s) => {
                    from_disk_cache.insert(bucket_index);
                    bucket_cache.insert(bucket_index, s);
                }
                None => to_fetch.push(bucket_index),
            }
        }

        if to_fetch.len() == 1 {
            let b = to_fetch[0];
            let fresh = client.merkle_subtree(in_tree_id, b).await?;
            bucket_cache.insert(b, fresh);
        } else if to_fetch.len() > 1 {
            let mut set = tokio::task::JoinSet::new();
            for b in to_fetch {
                let c = client.clone();
                set.spawn(async move {
                    let sub = c.merkle_subtree(in_tree_id, b).await?;
                    Ok::<_, WalletError>((b, sub))
                });
            }
            while let Some(joined) = set.join_next().await {
                let (b, fresh) = joined.map_err(|e| {
                    WalletError::Transport(format!("subtree fetch task join error: {e}"))
                })??;
                bucket_cache.insert(b, fresh);
            }
        }

        let first_sub_root = bucket_cache.values().next().map(|s| s.anchor_root);
        if let Some(sr) = first_sub_root {
            if sr != anchor_root && bucket_cache.values().all(|s| s.anchor_root == sr) {
                let fresh_root = client.merkle_root(in_tree_id).await?;
                root_resp = verify_merkle_root_checked(info, fresh_root, Some(in_tree_id))?;
                anchor_root = root_resp.anchor_root;
            }
        }

        let mut mismatch = false;
        for (&bucket_index, subtree) in &bucket_cache {
            match verify_subtree_attestation_against_verified_root(info, subtree, &root_resp) {
                Ok(()) => {}
                Err(err @ WalletError::InvalidSubtree(_)) => {
                    if from_disk_cache.contains(&bucket_index) {
                        let sub_key = FederationRecord::subtree_key(in_tree_id, bucket_index);
                        cached_subtrees.remove(&sub_key);
                    }
                    last_err = Some(err);
                    mismatch = true;
                    break;
                }
                Err(err) => {
                    if from_disk_cache.contains(&bucket_index) {
                        let sub_key = FederationRecord::subtree_key(in_tree_id, bucket_index);
                        cached_subtrees.remove(&sub_key);
                    }
                    return Err(err);
                }
            }
        }
        if mismatch {
            continue;
        }

        let mut witnesses = Vec::with_capacity(specs.len());
        let mut nullifiers = Vec::with_capacity(specs.len());
        let mut lock_hashes = Vec::with_capacity(specs.len());

        for spec in specs {
            let note_id = compute_note_id(&spec.secret);
            let cm =
                compute_commitment(fed_id, in_tree_id, spec.amount, &spec.lock_hash, &note_id)?;
            let nf = compute_nullifier(fed_id, in_tree_id, &cm, &spec.secret);
            let bucket_index = spec.leaf_index / SUBTREE_BUCKET_SIZE;
            let subtree = &bucket_cache[&bucket_index];

            match extract_verified_subtree_path(subtree, spec.leaf_index, &cm) {
                Ok(path) => {
                    witnesses.push(InputNoteWitness {
                        secret: spec.secret,
                        amount: spec.amount,
                        leaf_index: spec.leaf_index,
                        merkle_path: path.as_array()?,
                    });
                    nullifiers.push(nf);
                    lock_hashes.push(spec.lock_hash);
                }
                Err(err @ WalletError::InvalidSubtree(_)) => {
                    if from_disk_cache.contains(&bucket_index) {
                        let sub_key = FederationRecord::subtree_key(in_tree_id, bucket_index);
                        cached_subtrees.remove(&sub_key);
                    }
                    last_err = Some(err);
                    mismatch = true;
                    break;
                }
                Err(err) => return Err(err),
            }
        }

        if !mismatch {
            for (&bucket_index, subtree) in &bucket_cache {
                if !from_disk_cache.contains(&bucket_index)
                    && subtree.anchor_root == anchor_root
                    && subtree.bucket_height == SUBTREE_BUCKET_HEIGHT
                {
                    let sub_key = FederationRecord::subtree_key(in_tree_id, bucket_index);
                    cached_subtrees.insert(sub_key, subtree.clone());
                }
            }
            return Ok((witnesses, nullifiers, lock_hashes, anchor_root));
        }
    }

    Err(last_err.unwrap_or_else(|| {
        WalletError::InvalidSubtree("failed to fetch consistent input Merkle subtrees".into())
    }))
}

pub(crate) fn derive_output_from_secret(
    secret: Zeroizing<Hash32>,
    fed_id: &Hash32,
    tree_id: u32,
    amount: u64,
) -> WalletResult<DerivedHdOutput> {
    let note_id = compute_note_id(&secret);
    let commitment = compute_commitment(fed_id, tree_id, amount, &BEARER_LOCK_HASH, &note_id)?;
    let recovery_hint = encrypt_recovery_hint(&secret, amount, &BEARER_LOCK_HASH)?;
    Ok(DerivedHdOutput {
        secret,
        note_id,
        commitment,
        recovery_hint,
    })
}

fn derive_hd_output(
    master_seed: &[u8; 64],
    fed_id: &Hash32,
    tree_id: u32,
    counter: u32,
    amount: u64,
) -> WalletResult<DerivedHdOutput> {
    let secret = derive_note_secret(master_seed, fed_id, tree_id, counter);
    derive_output_from_secret(secret, fed_id, tree_id, amount)
}

fn current_unix_secs(fallback: u64) -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(fallback)
}

/// Query `/v1/restore` across `>= (N - M + 1)` distinct guardians (up to `M`) with independent
/// §8.5 padded/shuffled decoy batches per guardian and return the union of returned hints.
pub(crate) async fn restore_hints_union_for_client(
    client: &FederationClient,
    info: &FederationInfo,
    real_tags: &[HintTag],
) -> WalletResult<Vec<RestoreHintEntry>> {
    let num_guardians = client.urls().len();
    let threshold = info.custody.threshold as usize;
    let min_restore_guardians = if num_guardians == 1 {
        1
    } else {
        (info.custody.guardians_total as usize)
            .saturating_sub(threshold)
            .saturating_add(1)
            .max(1)
    };
    restore_hints_union_with_quorum(
        client,
        num_guardians,
        threshold,
        min_restore_guardians,
        real_tags,
    )
    .await
}

async fn restore_hints_union_with_quorum(
    client: &FederationClient,
    num_guardians: usize,
    threshold: usize,
    min_restore_guardians: usize,
    real_tags: &[HintTag],
) -> WalletResult<Vec<RestoreHintEntry>> {
    let mut union_hints = Vec::new();
    if num_guardians == 1 {
        let padded_tags = build_padded_restore_batch(real_tags);
        let resp = client
            .restore_at(
                &RestoreRequest {
                    hint_tags: padded_tags,
                },
                0,
            )
            .await?;
        union_hints.extend(resp.hints);
    } else {
        // Independent freshly-shuffled decoy batch per guardian (§8.5).
        let mut set = spawn_guardian_fanout(client, |c, idx| {
            let padded_tags = build_padded_restore_batch(real_tags);
            async move {
                c.restore_at(
                    &RestoreRequest {
                        hint_tags: padded_tags,
                    },
                    idx,
                )
                .await
            }
        });
        let mut responded = 0usize;
        let mut last_err: Option<WalletError> = None;
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(resp)) => {
                    responded += 1;
                    union_hints.extend(resp.hints);
                    if responded >= threshold {
                        break;
                    }
                }
                Ok(Err(e)) => {
                    last_err = Some(e);
                }
                Err(e) => {
                    last_err = Some(WalletError::Transport(format!(
                        "restore task join error: {e}"
                    )));
                }
            }
        }
        if responded < min_restore_guardians {
            return Err(last_err.unwrap_or_else(|| {
                WalletError::Transport(format!(
                    "insufficient guardians responded to /v1/restore ({responded} < required {min_restore_guardians})"
                ))
            }));
        }
    }
    Ok(union_hints)
}

#[allow(clippy::too_many_arguments)]
async fn scan_restore_hints_for_tree<F>(
    client: &FederationClient,
    fed_id: &Hash32,
    tree_id: u32,
    gap_limit: u32,
    num_guardians: usize,
    threshold: usize,
    min_restore_guardians: usize,
    derive_secret: F,
) -> WalletResult<(Vec<RestoredHintCandidate>, Option<u32>, usize)>
where
    F: Fn(u32) -> Zeroizing<Hash32>,
{
    let mut next_scan_counter = 0u32;
    let mut consecutive_misses = 0u32;
    let mut max_discovered_counter: Option<u32> = None;
    let mut hints_found = 0usize;

    let mut seen_candidates: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut candidates: Vec<RestoredHintCandidate> = Vec::new();

    while consecutive_misses < gap_limit {
        let window_size = 64u32.min(gap_limit.saturating_sub(consecutive_misses).max(1));
        let mut tag_to_counter: BTreeMap<HintTag, (u32, Hash32)> = BTreeMap::new();
        let mut real_tags = Vec::with_capacity(window_size as usize);

        for offset in 0..window_size {
            let c = next_scan_counter.saturating_add(offset);
            let secret = derive_secret(c);
            let tag = scruple_cash_core::derive_hint_tag(&secret);
            tag_to_counter.insert(tag, (c, *secret));
            real_tags.push(tag);
        }

        // H9: Query `/v1/restore` across >= (N - M + 1) distinct guardians (up to M)
        // with independent padded/shuffled decoy batches and union decrypted hints!
        let union_hints = restore_hints_union_with_quorum(
            client,
            num_guardians,
            threshold,
            min_restore_guardians,
            &real_tags,
        )
        .await?;

        let mut matched_counters = BTreeSet::new();
        for entry in union_hints {
            if entry.tree_id != tree_id {
                continue;
            }
            if let Some(&(counter, secret)) = tag_to_counter.get(&entry.tag) {
                if let Ok(pt) = decrypt_recovery_hint(&secret, &entry.ciphertext) {
                    if !seen_candidates.insert((counter, entry.leaf_index)) {
                        continue;
                    }
                    let note_id = compute_note_id(&secret);
                    if let Ok(cm) =
                        compute_commitment(fed_id, tree_id, pt.amount, &pt.lock_hash, &note_id)
                    {
                        let nullifier = compute_nullifier(fed_id, tree_id, &cm, &secret);
                        matched_counters.insert(counter);
                        max_discovered_counter = Some(
                            max_discovered_counter
                                .map(|m| m.max(counter))
                                .unwrap_or(counter),
                        );
                        hints_found += 1;
                        candidates.push(RestoredHintCandidate {
                            counter,
                            secret,
                            leaf_index: entry.leaf_index,
                            amount: pt.amount,
                            lock_hash: pt.lock_hash,
                            nullifier,
                        });
                    }
                }
            }
        }

        for offset in 0..window_size {
            let c = next_scan_counter.saturating_add(offset);
            if matched_counters.contains(&c) {
                consecutive_misses = 0;
            } else {
                consecutive_misses += 1;
            }
        }
        next_scan_counter = next_scan_counter.saturating_add(window_size);
    }

    Ok((candidates, max_discovered_counter, hints_found))
}

fn spawn_guardian_fanout<T, F, Fut>(
    client: &FederationClient,
    make_fut: F,
) -> tokio::task::JoinSet<WalletResult<T>>
where
    T: Send + 'static,
    F: Fn(FederationClient, usize) -> Fut,
    Fut: std::future::Future<Output = WalletResult<T>> + Send + 'static,
{
    let mut set = tokio::task::JoinSet::new();
    for idx in 0..client.urls().len() {
        set.spawn(make_fut(client.clone(), idx));
    }
    set
}

async fn cross_check_quote_quorum<Q, F, Fut, P>(
    client: &FederationClient,
    threshold: usize,
    retry_backoffs_ms: &[u64],
    fetch_at: F,
    matches: P,
    error_detail: String,
) -> WalletResult<()>
where
    Q: Send + 'static,
    F: Fn(FederationClient, usize) -> Fut,
    Fut: std::future::Future<Output = WalletResult<Q>> + Send + 'static,
    P: Fn(&Q) -> bool,
{
    for attempt in 0..=retry_backoffs_ms.len() {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(retry_backoffs_ms[attempt - 1])).await;
        }
        let mut set = spawn_guardian_fanout(client, &fetch_at);
        let mut agree_count = 0usize;
        while let Some(joined) = set.join_next().await {
            if let Ok(Ok(q_i)) = joined {
                if matches(&q_i) {
                    agree_count += 1;
                    if agree_count >= threshold {
                        return Ok(());
                    }
                }
            }
        }
    }
    Err(WalletError::InvalidResponse(error_detail))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn prove_and_build_swap(
    federation_id: Hash32,
    request_id: String,
    in_tree_id: u32,
    out_tree_id: u32,
    anchor_root: Hash32,
    nullifiers: Vec<Hash32>,
    out_commitments: Vec<Hash32>,
    in_lock_hashes: Vec<Hash32>,
    fee: u64,
    bind_digest: Hash32,
    inputs: Vec<InputNoteWitness>,
    outputs: Vec<OutputNoteWitness>,
    lock_witnesses: Vec<LockAuthorization>,
    recovery_hints: Vec<RecoveryHintEnvelope>,
) -> WalletResult<SwapRequest> {
    let pub_inputs = SwapMeltPublicInputs {
        federation_id,
        in_tree_id,
        out_tree_id,
        anchor_root,
        nullifiers: nullifiers.clone(),
        out_commitments: out_commitments.clone(),
        in_lock_hashes: in_lock_hashes.clone(),
        melt_amount: 0,
        fee,
        bind_digest,
    };
    let proof = prove_blocking(pub_inputs, SwapMeltWitness { inputs, outputs }).await?;
    Ok(SwapRequest {
        request_id,
        in_tree_id,
        out_tree_id,
        anchor_root,
        nullifiers,
        out_commitments,
        in_lock_hashes,
        fee,
        bind_digest,
        stark_proof_b64: BASE64_STD.encode(proof.as_bytes()),
        lock_witnesses,
        recovery_hints,
    })
}

pub(crate) fn validate_swap_fee(swap_fee: u64) -> WalletResult<()> {
    if swap_fee > MAX_REASONABLE_SWAP_FEE_GRAINS {
        return Err(WalletError::InvalidResponse(format!(
            "swap_fee_grains {swap_fee} exceeds client safety ceiling {MAX_REASONABLE_SWAP_FEE_GRAINS}"
        )));
    }
    Ok(())
}

/// Refuse to create a wallet where anything already sits at the wallet file's path, including a
/// broken symlink, and report a real error, such as a denied permission, instead of hiding it.
fn ensure_no_wallet(store: &WalletStore) -> WalletResult<()> {
    match std::fs::symlink_metadata(store.path()) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(WalletError::Storage(format!(
            "cannot check for an existing wallet at {}: {e}",
            store.path().display()
        ))),
        Ok(_) => Err(WalletError::Storage(format!(
            "wallet already exists at {}; use open or choose a different --wallet-dir",
            store.path().display()
        ))),
    }
}

pub(crate) fn evict_oldest_if_over<V, K: Ord>(
    map: &mut BTreeMap<String, V>,
    max_len: usize,
    key_fn: impl Fn(&V) -> K,
) {
    while map.len() > max_len {
        let oldest = map
            .iter()
            .min_by_key(|(_, v)| key_fn(v))
            .map(|(k, _)| k.clone());
        match oldest {
            Some(k) => {
                map.remove(&k);
            }
            None => break,
        }
    }
}

fn extract_htlc_checkstate_entry(
    resp: &scruple_cash_core::CheckStateResponse,
    padded_len: usize,
    pos: usize,
    lock_desc: &LockDescriptor,
    guardian_label: &str,
) -> WalletResult<(NullifierState, Option<Hash32>)> {
    if resp.states.len() != padded_len {
        return Err(WalletError::InvalidResponse(format!(
            "{guardian_label} checkstate returned {} states, expected {padded_len}",
            resp.states.len()
        )));
    }
    if !resp.preimages.is_empty() && resp.preimages.len() != padded_len {
        return Err(WalletError::InvalidResponse(format!(
            "{guardian_label} checkstate returned {} preimages, expected {padded_len}",
            resp.preimages.len()
        )));
    }
    let st = resp.states[pos];
    if let Some(candidate) = resp.preimages.get(pos).copied().flatten() {
        if st != NullifierState::Spent {
            return Err(WalletError::InvalidResponse(format!(
                "{guardian_label} returned HTLC preimage for non-SPENT note ({st:?})"
            )));
        }
        if !lock_desc.verify_htlc_preimage(&candidate) {
            return Err(WalletError::InvalidResponse(format!(
                "{guardian_label} returned HTLC preimage failing lock digest verification"
            )));
        }
        return Ok((st, Some(candidate)));
    }
    Ok((st, None))
}

pub(crate) async fn fetch_attested_latest_root_with_client(
    client: &FederationClient,
    info: &FederationInfo,
) -> WalletResult<VerifiedMerkleRoot> {
    let tree_id = info.trees.active_tree_id;
    let n_urls = client.urls().len();
    if n_urls == 1 {
        let root_resp = client.merkle_root_at(tree_id, 0).await?;
        let verified = verify_merkle_root_checked(info, root_resp, Some(tree_id))?;
        if verified.state != TreeState::Active {
            return Err(WalletError::InvalidAttestation(format!(
                "active tree {tree_id} root response has non-Active state {:?}",
                verified.state
            )));
        }
        return Ok(verified);
    }

    let threshold = info.custody.threshold as usize;
    let min_honest = (info.custody.guardians_total as usize)
        .saturating_sub(threshold)
        .saturating_add(1)
        .max(1);

    let mut valid_roots: Vec<VerifiedMerkleRoot> = Vec::new();
    let mut last_err: Option<WalletError> = None;

    // On a freshly-bootstrapped Epoch-0 distributed cluster, probing all N guardians concurrently
    // causes N simultaneous lazy `AdvanceClock` BFT rounds. Probe sequentially (starting with
    // guardian index `1 % n_urls`, the Epoch-1 leader under round-robin `(epoch_seq + view) % N`,
    // to avoid an extra follower->leader forward hop) until one guardian commits Epoch 1 with
    // `>= M` ML-DSA-65 sigs, then verify across `>= (N - M + 1)` distinct guardians!
    if info.epoch_id == 0 {
        for offset in 0..n_urls {
            let idx = (1 + offset) % n_urls;
            match client.merkle_root_at(tree_id, idx).await {
                Ok(root_resp)
                    if root_resp.tree_id == tree_id
                        && root_resp.state == TreeState::Active
                        && verify_merkle_root_response(info, &root_resp).is_ok() =>
                {
                    // Allow peers briefly to finish async Phase-3 `commit-qc` finalization.
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    break;
                }
                Ok(_) | Err(_) => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }

    for attempt in 0..5usize {
        valid_roots.clear();
        let mut non_active_count = 0usize;
        let mut set = spawn_guardian_fanout(client, move |c, idx| async move {
            c.merkle_root_at(tree_id, idx).await
        });

        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(root_resp)) => {
                    if root_resp.tree_id != tree_id || root_resp.state != TreeState::Active {
                        if root_resp.tree_id == tree_id && root_resp.state != TreeState::Active {
                            non_active_count += 1;
                        }
                        last_err = Some(WalletError::InvalidAttestation(format!(
                            "merkle root response invalid tree_id/state: tree_id={}, state={:?}",
                            root_resp.tree_id, root_resp.state
                        )));
                        continue;
                    }
                    let existing = valid_roots.iter().find(|v| {
                        v.epoch_id == root_resp.epoch_id
                            && v.epoch_timestamp == root_resp.epoch_timestamp
                            && v.tree_id == root_resp.tree_id
                            && v.leaf_count == root_resp.leaf_count
                            && v.anchor_root == root_resp.anchor_root
                            && v.guardian_sigs == root_resp.guardian_sigs
                    });
                    let verified = if let Some(v) = existing {
                        v.clone()
                    } else {
                        match verify_merkle_root_checked(info, root_resp, Some(tree_id)) {
                            Ok(v) => v,
                            Err(e) => {
                                last_err = Some(e);
                                continue;
                            }
                        }
                    };
                    valid_roots.push(verified);
                    if valid_roots.len() >= threshold {
                        break;
                    }
                }
                Ok(Err(e)) => {
                    last_err = Some(e);
                }
                Err(e) => {
                    last_err = Some(WalletError::Transport(format!(
                        "merkle_root task join error: {e}"
                    )));
                }
            }
        }

        if valid_roots.len() >= min_honest {
            break;
        }
        // Bail early on tree rotation instead of burning 1.6s across 5 retries when >= M
        // guardians already report the speculative tree as Retired/Pruned.
        if non_active_count >= threshold {
            break;
        }
        if attempt + 1 < 5 {
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    }

    if valid_roots.len() < min_honest {
        return Err(last_err.unwrap_or_else(|| {
            WalletError::InvalidAttestation(format!(
                "valid attested root responses {} < required N - M + 1 ({min_honest})",
                valid_roots.len()
            ))
        }));
    }

    let best = valid_roots
        .into_iter()
        .max_by_key(|r| (r.epoch_id, r.epoch_timestamp))
        .expect("valid_roots is non-empty");
    Ok(best)
}

/// Ensure every resolved guardian URL fits within `TokenV1`'s UTF-8 byte cap (`MAX_URL_LEN`).
fn validate_guardian_url_lengths(urls: &[String]) -> WalletResult<()> {
    for u in urls {
        if u.len() > MAX_URL_LEN {
            return Err(WalletError::InvalidFederation(format!(
                "guardian URL length {} exceeds max {MAX_URL_LEN} bytes",
                u.len()
            )));
        }
    }
    Ok(())
}

/// Normalize a guardian HTTP(S) URL so case, trailing slashes, and default ports (`:80`/`:443`)
/// deduplicate canonically and cannot be used for URL-alias vote inflation.
fn normalize_guardian_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = reqwest::Url::parse(trimmed).ok()?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => return None,
    }
    parsed.host_str()?;
    Some(parsed.as_str().trim_end_matches('/').to_string())
}

/// Deterministic BLAKE3 commitment over all security-critical fields of a `FederationInfo`
/// (excluding only transient `epoch_id`, `epoch_timestamp`, `bft_epoch_seq`, and mutable
/// guardian `name`/`url`), so `/v1/info` quorum checks require `>= M` agreement on guardian
/// ID-to-key bindings, fees, status, migration metadata, limits, L1 policy, vault addresses, and
/// (when `include_trees` is true) both `active_tree_id` and `retired_trees`.
fn federation_info_quorum_digest(info: &FederationInfo, include_trees: bool) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(b"scruple-wallet-info-quorum-v1");
    h.update(&info.federation_id);
    h.update(&[
        info.suite_id,
        info.custody.threshold,
        info.custody.guardians_total,
    ]);
    let net_bytes = info.network.to_string();
    h.update(&(net_bytes.len() as u32).to_le_bytes());
    h.update(net_bytes.as_bytes());
    h.update(&[match info.custody.mode {
        CustodyMode::FederatedXsl2Tiered => 1,
        CustodyMode::SingleNodeDev => 2,
    }]);
    h.update(&[match info.status {
        scruple_cash_core::FederationStatus::Active => 1,
        scruple_cash_core::FederationStatus::Migrating => 2,
    }]);
    match info.migration_target_fed_id {
        Some(target) => {
            h.update(&[1]);
            h.update(&target);
        }
        None => {
            h.update(&[0]);
        }
    }
    match info.migration_deadline_unix {
        Some(dl) => {
            h.update(&[1]);
            h.update(&dl.to_le_bytes());
        }
        None => {
            h.update(&[0]);
        }
    }

    // Bind every `guardian_id` to its exact `(mldsa65_pk, cold_master_pk, hot_master_pk)`.
    let mut guardians: Vec<_> = info.custody.guardians.iter().collect();
    guardians.sort_by_key(|g| g.guardian_id);
    h.update(&(guardians.len() as u32).to_le_bytes());
    for g in guardians {
        h.update(&[g.guardian_id]);
        h.update(&(g.mldsa65_pk.len() as u32).to_le_bytes());
        h.update(&g.mldsa65_pk);
        h.update(&g.cold_master_pk);
        h.update(&g.hot_master_pk);
    }

    let hash_str_slice = |h: &mut blake3::Hasher, list: &[String]| {
        h.update(&(list.len() as u32).to_le_bytes());
        for s in list {
            h.update(&(s.len() as u32).to_le_bytes());
            h.update(s.as_bytes());
        }
    };
    hash_str_slice(&mut h, &info.custody.cold_vault_addrs);
    hash_str_slice(&mut h, &info.custody.hot_pool_addrs);
    h.update(&info.custody.hot_pool_cap_grains.to_le_bytes());
    h.update(&info.custody.hot_hourly_rate_limit_grains.to_le_bytes());
    h.update(&info.custody.hot_daily_rate_limit_grains.to_le_bytes());
    h.update(&info.custody.hot_refill_threshold_grains.to_le_bytes());

    h.update(&info.fees.swap_fee_grains.to_le_bytes());
    h.update(&info.fees.min_melt_fee_reserve_grains.to_le_bytes());

    h.update(&info.limits.min_mint_grains.to_le_bytes());
    h.update(&info.limits.max_mint_grains.to_le_bytes());
    h.update(&info.limits.min_melt_grains.to_le_bytes());
    h.update(&info.limits.max_melt_grains.to_le_bytes());
    h.update(&(info.limits.max_stark_proof_bytes as u64).to_le_bytes());
    match info.limits.max_total_deposits_grains {
        Some(cap) => {
            h.update(&[1]);
            h.update(&cap.to_le_bytes());
        }
        None => {
            h.update(&[0]);
        }
    }

    h.update(&info.l1_policy.standard_confirmations.to_le_bytes());
    match info.l1_policy.fast_confirmations {
        Some(fc) => {
            h.update(&[1]);
            h.update(&fc.to_le_bytes());
        }
        None => {
            h.update(&[0]);
        }
    }
    h.update(&info.l1_policy.fast_mint_max_grains.to_le_bytes());
    h.update(&info.l1_policy.melt_batch_interval_secs.to_le_bytes());
    h.update(&info.l1_policy.melt_timeout_secs.to_le_bytes());
    h.update(&info.l1_policy.late_deposit_monitor_secs.to_le_bytes());

    // Canonical effective supported lock tags: empty (legacy mint) normalizes to [0x01, 0x02]
    // so mixed old + new-disabled guardians agree during rolling upgrades, while a single
    // Byzantine guardian advertising 0x03 cannot defeat quorum capability verification.
    let lock_tags = info.effective_supported_lock_tags();
    h.update(&(lock_tags.len() as u32).to_le_bytes());
    h.update(&lock_tags);

    if include_trees {
        h.update(&info.trees.active_tree_id.to_le_bytes());
        let mut retired: Vec<_> = info.trees.retired_trees.iter().collect();
        retired.sort_by_key(|t| t.tree_id);
        h.update(&(retired.len() as u32).to_le_bytes());
        for t in retired {
            h.update(&t.tree_id.to_le_bytes());
            h.update(&t.final_root);
            h.update(&t.leaf_count.to_le_bytes());
            h.update(&t.retired_at_epoch.to_le_bytes());
            h.update(&t.sunset_unix.to_le_bytes());
        }
    }

    *h.finalize().as_bytes()
}

/// Ensure a speculatively verified root (verified against `cached_info` during parallel sync) is
/// also valid under the freshly fetched `info` whenever guardian signing metadata changed.
pub(crate) fn reverify_root_if_guardians_changed(
    info: &FederationInfo,
    cached_info: &FederationInfo,
    spec_root: VerifiedMerkleRoot,
) -> WalletResult<VerifiedMerkleRoot> {
    let mut new_keys: Vec<(u8, &[u8])> = info
        .custody
        .guardians
        .iter()
        .map(|g| (g.guardian_id, g.mldsa65_pk.as_slice()))
        .collect();
    let mut old_keys: Vec<(u8, &[u8])> = cached_info
        .custody
        .guardians
        .iter()
        .map(|g| (g.guardian_id, g.mldsa65_pk.as_slice()))
        .collect();
    new_keys.sort_by_key(|(id, _)| *id);
    old_keys.sort_by_key(|(id, _)| *id);
    if new_keys == old_keys
        && info.federation_id == cached_info.federation_id
        && info.custody.threshold == cached_info.custody.threshold
        && info.custody.guardians_total == cached_info.custody.guardians_total
    {
        return Ok(spec_root);
    }
    let expected_tree = info.trees.active_tree_id;
    verify_merkle_root_checked(info, spec_root.into_inner(), Some(expected_tree))
}

fn try_extract_quorum_info(valid_infos: &[FederationInfo]) -> Option<FederationInfo> {
    try_extract_quorum_info_with_remaining(valid_infos, 0)
}

fn try_extract_quorum_info_with_remaining(
    valid_infos: &[FederationInfo],
    remaining_guardians: usize,
) -> Option<FederationInfo> {
    let mut by_digest: BTreeMap<Hash32, Vec<&FederationInfo>> = BTreeMap::new();
    for info in valid_infos {
        by_digest
            .entry(federation_info_quorum_digest(info, true))
            .or_default()
            .push(info);
    }
    for group in by_digest.into_values() {
        let threshold = group[0].custody.threshold as usize;
        if group.len() >= threshold {
            let disclosure_votes = group.iter().filter(|i| i.htlc_preimage_disclosure).count();
            // Do not early-exit while additional in-flight guardians could still tip
            // `htlc_preimage_disclosure` across `threshold` (e.g., 3-of-4 rolling upgrade).
            if disclosure_votes < threshold && disclosure_votes + remaining_guardians >= threshold {
                continue;
            }
            let mut chosen = group[0].clone();
            chosen.htlc_preimage_disclosure = disclosure_votes >= threshold;
            return Some(chosen);
        }
    }
    None
}

pub(crate) fn derive_receive_request_id_from_secret(secret: &Hash32, nf0: &Hash32) -> String {
    let note_id = compute_note_id(secret);
    let mut h = blake3::Hasher::new();
    h.update(b"scruple-wallet-receive-req-v1");
    h.update(nf0);
    h.update(&note_id);
    format!("rx_{}", hex::encode(&h.finalize().as_bytes()[..12]))
}

fn derive_receive_request_id(
    master_seed: &[u8; 64],
    fed_id: &Hash32,
    out_tree_id: u32,
    counter: u32,
    nf0: &Hash32,
) -> String {
    let secret = derive_note_secret(master_seed, fed_id, out_tree_id, counter);
    derive_receive_request_id_from_secret(&secret, nf0)
}

fn mint_quote_state_rank(state: MintQuoteState) -> u8 {
    match state {
        MintQuoteState::Issued => 5,
        MintQuoteState::Paid => 4,
        MintQuoteState::SeenMempool => 3,
        MintQuoteState::Unpaid => 2,
        MintQuoteState::Expired => 1,
        MintQuoteState::DoubleSpendDetected => 0,
    }
}

pub(crate) fn is_tree_rotation_rejection(err: &WalletError) -> bool {
    match err {
        WalletError::Api { status, detail, .. } if *status == 400 || *status == 409 => {
            let lower = detail.to_ascii_lowercase();
            lower.contains("active_tree_id")
                || lower.contains("out_tree_id")
                || lower.contains("tree_id")
                || lower.contains("rotated")
        }
        _ => false,
    }
}

/// Build a shuffled `/v1/checkstate` batch padded with cryptographically random 32-byte decoy
/// nullifiers to at least `32` and a multiple of `32` per SIP-0002 §8.5.
///
/// Returns `(padded_and_shuffled_nullifiers, index_of_each_real_nullifier)`.
pub fn build_padded_checkstate_batch(real_nullifiers: &[Hash32]) -> (Vec<Hash32>, Vec<usize>) {
    let target_len = real_nullifiers
        .len()
        .max(CHECKSTATE_PADDING_MULTIPLE)
        .div_ceil(CHECKSTATE_PADDING_MULTIPLE)
        * CHECKSTATE_PADDING_MULTIPLE;
    let target_len = target_len.min(MAX_CHECKSTATE_BATCH);

    let mut tagged: Vec<(Option<usize>, Hash32)> = Vec::with_capacity(target_len);
    for (i, &nf) in real_nullifiers.iter().enumerate() {
        tagged.push((Some(i), nf));
    }
    while tagged.len() < target_len {
        let mut decoy = [0u8; 32];
        OsRng.fill_bytes(&mut decoy);
        tagged.push((None, decoy));
    }
    tagged.shuffle(&mut OsRng);

    let mut real_positions = vec![0usize; real_nullifiers.len()];
    let mut out = Vec::with_capacity(tagged.len());
    for (pos, (real_idx, nf)) in tagged.into_iter().enumerate() {
        if let Some(ri) = real_idx {
            real_positions[ri] = pos;
        }
        out.push(nf);
    }
    (out, real_positions)
}

/// Build a shuffled `/v1/restore` batch padded with cryptographically random 16-byte decoy
/// hint tags to a multiple of `64` (<= `MAX_RESTORE_BATCH = 256`) per SIP-0002 §8.5.
pub fn build_padded_restore_batch(real_tags: &[HintTag]) -> Vec<HintTag> {
    let target_len = real_tags
        .len()
        .max(RESTORE_PADDING_MULTIPLE)
        .div_ceil(RESTORE_PADDING_MULTIPLE)
        * RESTORE_PADDING_MULTIPLE;
    let target_len = target_len.min(MAX_RESTORE_BATCH);

    let mut out = Vec::with_capacity(target_len);
    out.extend_from_slice(real_tags);
    while out.len() < target_len {
        let mut decoy = [0u8; 16];
        OsRng.fill_bytes(&mut decoy);
        out.push(decoy);
    }
    out.shuffle(&mut OsRng);
    out
}

pub(crate) fn compute_completed_receive_key(
    fed_id: &Hash32,
    in_tree_id: u32,
    nullifiers: &[Hash32],
) -> String {
    let mut buf = Vec::with_capacity(4 + nullifiers.len() * 32);
    buf.extend_from_slice(&(nullifiers.len() as u32).to_le_bytes());
    for nf in nullifiers {
        buf.extend_from_slice(nf);
    }
    let digest = scruple_cash_core::blake3_domain(b"scruple-wallet-completed-rx-v1", &buf);
    format!(
        "{}:{}:{}",
        hex::encode(fed_id),
        in_tree_id,
        hex::encode(digest)
    )
}

fn random_request_id(prefix: &str) -> String {
    let mut rnd = [0u8; 12];
    OsRng.fill_bytes(&mut rnd);
    format!("{prefix}_{}", hex::encode(rnd))
}

async fn prove_blocking(
    pub_inputs: SwapMeltPublicInputs,
    witness: SwapMeltWitness,
) -> WalletResult<scruple_cash_zk::StarkProofBytes> {
    tokio::task::spawn_blocking(move || prove_swap_melt(&pub_inputs, &witness))
        .await
        .map_err(|e| WalletError::Storage(format!("STARK prover worker join error: {e}")))?
        .map_err(WalletError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple_cash_core::LOCK_TAG_P2PK;

    #[test]
    fn from_mnemonic_never_replaces_an_existing_wallet() {
        let dir = tempfile::tempdir().unwrap();
        let (wallet, words) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
        let path = wallet.store.path().to_path_buf();
        drop(wallet);
        let before = std::fs::read(&path).unwrap();

        let other_words = generate_mnemonic_24().unwrap().to_string();
        for phrase in [&other_words, &words] {
            let err = Wallet::from_mnemonic(dir.path(), Network::Devnet, phrase, None, None);
            assert!(matches!(err, Err(WalletError::Storage(_))));
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
    }

    #[cfg(unix)]
    #[test]
    fn new_wallets_refuse_a_broken_symlink_at_the_wallet_path() {
        let dir = tempfile::tempdir().unwrap();
        let (wallet, words) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
        let path = wallet.store.path().to_path_buf();
        drop(wallet);
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(dir.path().join("missing"), &path).unwrap();

        let err = Wallet::from_mnemonic(dir.path(), Network::Devnet, &words, None, None);
        assert!(matches!(err, Err(WalletError::Storage(_))));
        let err = Wallet::init(dir.path(), Network::Devnet, None, None);
        assert!(matches!(err, Err(WalletError::Storage(_))));
        assert!(std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(!dir.path().join("missing").exists());
    }

    #[test]
    fn privacy_batch_padding_meets_sip0002_rules() {
        let nf1 = [[0x11u8; 32]];
        let (batch, pos) = build_padded_checkstate_batch(&nf1);
        assert_eq!(batch.len(), 32);
        assert_eq!(batch[pos[0]], nf1[0]);

        let nfs: Vec<Hash32> = (0u8..33).map(|i| [i; 32]).collect();
        let (batch2, pos2) = build_padded_checkstate_batch(&nfs);
        assert_eq!(batch2.len(), 64);
        for (i, &p) in pos2.iter().enumerate() {
            assert_eq!(batch2[p], nfs[i]);
        }

        let tags: Vec<HintTag> = (0u8..10).map(|i| [i; 16]).collect();
        let rbatch = build_padded_restore_batch(&tags);
        assert_eq!(rbatch.len(), 64);
        for t in &tags {
            assert!(rbatch.contains(t));
        }

        let tags2: Vec<HintTag> = (0u8..70).map(|i| [i; 16]).collect();
        let rbatch2 = build_padded_restore_batch(&tags2);
        assert_eq!(rbatch2.len(), 128);
    }

    #[test]
    fn coin_selection_prefers_exact_single_then_exact_pair_avoiding_three_input_cliff() {
        let dir = tempfile::tempdir().unwrap();
        let (mut wallet, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
        let fed_id = [0x33u8; 32];
        let info = FederationInfo {
            federation_id: fed_id,
            network: Network::Devnet,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            status: scruple_cash_core::FederationStatus::Active,
            migration_target_fed_id: None,
            migration_deadline_unix: None,
            custody: scruple_cash_core::CustodyConfig {
                mode: CustodyMode::SingleNodeDev,
                threshold: 1,
                guardians_total: 1,
                guardians: Vec::new(),
                cold_vault_addrs: Vec::new(),
                hot_pool_addrs: Vec::new(),
                hot_pool_cap_grains: 0,
                hot_hourly_rate_limit_grains: 0,
                hot_daily_rate_limit_grains: 0,
                hot_refill_threshold_grains: 0,
            },
            trees: scruple_cash_core::TreesInfo {
                active_tree_id: 0,
                retired_trees: Vec::new(),
            },
            fees: scruple_cash_core::FeePolicy {
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 1_000,
            },
            limits: scruple_cash_core::MintLimits {
                min_mint_grains: 1_000,
                max_mint_grains: 100_000_000,
                min_melt_grains: 1_000,
                max_melt_grains: 100_000_000,
                max_stark_proof_bytes: 65_536,
                max_total_deposits_grains: None,
            },
            l1_policy: scruple_cash_core::L1Policy {
                standard_confirmations: 1,
                fast_confirmations: None,
                fast_mint_max_grains: 0,
                melt_batch_interval_secs: 60,
                melt_timeout_secs: 3600,
                late_deposit_monitor_secs: 3600,
            },
            epoch_id: 1,
            epoch_timestamp: 1_800_000_000,
            bft_epoch_seq: Some(0),
            supported_lock_tags: vec![],
            htlc_preimage_disclosure: false,
        };

        for (i, amt) in [60u64, 50, 40, 20].into_iter().enumerate() {
            wallet.data.notes.push(WalletNote {
                id: format!("n{i}"),
                fed_id,
                tree_id: 0,
                leaf_index: i as u32,
                amount: amt,
                lock_hash: BEARER_LOCK_HASH,
                lock_desc: None,
                secret: [i as u8 + 1; 32],
                hd_counter: Some(i as u32),
                state: WalletNoteState::Unspent,
                cached_path: None,
                cached_anchor_root: None,
            });
        }

        // Exact 1-note match -> 1 input, 0 change (64 slots = 16,384 rows).
        let sel1 = wallet
            .select_unspent_bearer_notes(&fed_id, 50, &info)
            .unwrap();
        assert_eq!(sel1.len(), 1);
        assert_eq!(sel1[0].amount, 50);

        // Exact 2-note match -> picks [60, 40] (0 change!) instead of [60, 50] (10 change).
        let sel2 = wallet
            .select_unspent_bearer_notes(&fed_id, 100, &info)
            .unwrap();
        let mut amts2: Vec<u64> = sel2.iter().map(|n| n.amount).collect();
        amts2.sort_unstable();
        assert_eq!(amts2, vec![40, 60]);

        // Non-exact 2-note match -> stays at 2 inputs ([60, 50]) below 3-input cliff.
        let sel3 = wallet
            .select_unspent_bearer_notes(&fed_id, 105, &info)
            .unwrap();
        assert_eq!(sel3.len(), 2);
        assert_eq!(sel3.iter().map(|n| n.amount).sum::<u64>(), 110);

        // Needs 3 inputs -> falls back to largest-first [60, 50, 40].
        let sel4 = wallet
            .select_unspent_bearer_notes(&fed_id, 130, &info)
            .unwrap();
        assert_eq!(sel4.len(), 3);
        assert_eq!(sel4.iter().map(|n| n.amount).sum::<u64>(), 150);
    }

    #[test]
    fn quorum_info_rejects_fast_byzantine_guardian_id_swap_and_poisoned_fields() {
        let mut honest = FederationInfo {
            federation_id: [0x44u8; 32],
            network: Network::Devnet,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            status: scruple_cash_core::FederationStatus::Active,
            migration_target_fed_id: None,
            migration_deadline_unix: None,
            custody: scruple_cash_core::CustodyConfig {
                mode: CustodyMode::FederatedXsl2Tiered,
                threshold: 3,
                guardians_total: 4,
                guardians: (0u8..4)
                    .map(|id| scruple_cash_core::GuardianDescriptor {
                        guardian_id: id,
                        name: format!("g{id}"),
                        url: format!("https://g{id}.example.com"),
                        mldsa65_pk: vec![id + 1; 32],
                        cold_master_pk: [id + 10; PK_LEN],
                        hot_master_pk: [id + 20; PK_LEN],
                    })
                    .collect(),
                cold_vault_addrs: vec!["dxsl1z_cold".into()],
                hot_pool_addrs: vec!["dxsl1z_hot".into()],
                hot_pool_cap_grains: 1_000_000,
                hot_hourly_rate_limit_grains: 100_000,
                hot_daily_rate_limit_grains: 500_000,
                hot_refill_threshold_grains: 50_000,
            },
            trees: scruple_cash_core::TreesInfo {
                active_tree_id: 1,
                retired_trees: vec![scruple_cash_core::RetiredTreeInfo {
                    tree_id: 0,
                    final_root: [0x11u8; 32],
                    leaf_count: 10,
                    retired_at_epoch: 5,
                    sunset_unix: 1_900_000_000,
                }],
            },
            fees: scruple_cash_core::FeePolicy {
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 1_000,
            },
            limits: scruple_cash_core::MintLimits {
                min_mint_grains: 1_000,
                max_mint_grains: 100_000_000,
                min_melt_grains: 1_000,
                max_melt_grains: 100_000_000,
                max_stark_proof_bytes: 65_536,
                max_total_deposits_grains: None,
            },
            l1_policy: scruple_cash_core::L1Policy {
                standard_confirmations: 1,
                fast_confirmations: None,
                fast_mint_max_grains: 0,
                melt_batch_interval_secs: 60,
                melt_timeout_secs: 3600,
                late_deposit_monitor_secs: 3600,
            },
            epoch_id: 10,
            epoch_timestamp: 1_800_000_000,
            bft_epoch_seq: Some(10),
            supported_lock_tags: vec![],
            htlc_preimage_disclosure: false,
        };

        // Case 1: Fast Byzantine G0 swaps guardian_id 0 <-> 1 while keeping identical
        // (federation_id, fees, active_tree_id). Must NEVER be accepted as quorum!
        let mut swapped = honest.clone();
        swapped.custody.guardians[0].guardian_id = 1;
        swapped.custody.guardians[1].guardian_id = 0;

        // With [swapped, honest, honest] (only 2 honest), quorum MUST NOT trigger!
        assert!(
            try_extract_quorum_info(&[swapped.clone(), honest.clone(), honest.clone()]).is_none()
        );
        // Once the 3rd honest arrives (even with different transient epoch/name/url), quorum picks honest!
        let mut honest_diff_transient = honest.clone();
        honest_diff_transient.epoch_id = 11;
        honest_diff_transient.custody.guardians[0].name = "renamed".into();
        let chosen = try_extract_quorum_info(&[
            swapped,
            honest.clone(),
            honest.clone(),
            honest_diff_transient,
        ])
        .expect("3 honest guardians must reach quorum");
        assert_eq!(chosen.custody.guardians[0].guardian_id, 0);
        assert_eq!(chosen.custody.guardians[0].mldsa65_pk, vec![1u8; 32]);

        // Case 2: Fast Byzantine G0 strips retired_trees or injects Migrating status.
        let mut poisoned_meta = honest.clone();
        poisoned_meta.trees.retired_trees.clear();
        poisoned_meta.status = scruple_cash_core::FederationStatus::Migrating;
        poisoned_meta.migration_target_fed_id = Some([0xEE; 32]);
        assert!(
            try_extract_quorum_info(&[poisoned_meta.clone(), honest.clone(), honest.clone()])
                .is_none()
        );
        honest.epoch_id = 12;
        let chosen2 = try_extract_quorum_info(&[
            poisoned_meta,
            honest.clone(),
            honest.clone(),
            honest.clone(),
        ])
        .unwrap();
        assert_eq!(chosen2.status, scruple_cash_core::FederationStatus::Active);
        assert_eq!(chosen2.trees.retired_trees.len(), 1);
    }

    #[test]
    fn normalize_guardian_url_deduplicates_aliases_and_rejects_non_http() {
        assert_eq!(
            normalize_guardian_url("HTTP://Example.COM:80/"),
            Some("http://example.com".to_string())
        );
        assert_eq!(
            normalize_guardian_url("https://G0.Scruple.Money:443///"),
            Some("https://g0.scruple.money".to_string())
        );
        assert_eq!(
            normalize_guardian_url("http://127.0.0.1:3338/"),
            Some("http://127.0.0.1:3338".to_string())
        );
        assert_eq!(normalize_guardian_url("ftp://example.com"), None);
        assert_eq!(normalize_guardian_url("file:///etc/passwd"), None);
        assert_eq!(normalize_guardian_url("   "), None);
    }

    #[test]
    fn resolve_mint_claim_secret_scans_beyond_32_and_supports_restored_and_explicit_indices() {
        let dir = tempfile::tempdir().unwrap();
        let (mut wallet, _mnemonic) =
            Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
        let fed_id = [0x42u8; 32];
        let fed_key = hex::encode(fed_id);

        let dummy_quote = |pk: [u8; PK_LEN]| MintQuote {
            quote_id: "mq_restore_test".to_string(),
            address: "dxsl1ztest".to_string(),
            amount_grains: 10_000,
            credited_grains: 10_000,
            confirmations: 6,
            required_confirmations: 6,
            state: MintQuoteState::Paid,
            expiry_unix: 1_800_003_600,
            monitor_until_unix: 1_802_595_600,
            l1_txid: None,
            claim_pubkey: Some(pk),
            guardian_sigs: Vec::new(),
            additional_quote_ids: Vec::new(),
        };

        // 1. Restored wallet (counter == 0) resolves an uncached quote at index 10 (> old cap of 4).
        let (pk10, _sk10) = derive_mint_claim_keypair(&wallet.master_seed, &fed_id, 10);
        let (found10, _) = wallet
            .resolve_mint_claim_secret(&fed_id, &dummy_quote(pk10), None)
            .expect("restored wallet must resolve index 10 without cached quote metadata");
        assert_eq!(found10, Some(10));

        // 2. High-counter wallet (counter == 45 >= 32) resolves index 44 without being capped at 32.
        wallet.data.mint_claim_counters.insert(fed_key, 45);
        let (pk44, _sk44) = derive_mint_claim_keypair(&wallet.master_seed, &fed_id, 44);
        let (found44, _) = wallet
            .resolve_mint_claim_secret(&fed_id, &dummy_quote(pk44), None)
            .expect("high-counter wallet must resolve index 44 above old 32 cap");
        assert_eq!(found44, Some(44));

        // 3. Explicit index hint resolves arbitrary indices far beyond the automatic scan window.
        let (pk500, _sk500) = derive_mint_claim_keypair(&wallet.master_seed, &fed_id, 500);
        let (found500, _) = wallet
            .resolve_mint_claim_secret(&fed_id, &dummy_quote(pk500), Some(500))
            .expect("explicit claim_key_index hint must resolve index 500 in O(1)");
        assert_eq!(found500, Some(500));
    }

    struct CountingTcpServer {
        addr: std::net::SocketAddr,
        hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl CountingTcpServer {
        fn start(static_http_response: Option<String>) -> Self {
            use std::io::{Read, Write};
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            use std::sync::Arc;

            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let hits_bg = Arc::clone(&hits);
            let stop_bg = Arc::clone(&stop);

            let handle = std::thread::spawn(move || {
                while let Ok((mut stream, _)) = listener.accept() {
                    if stop_bg.load(Ordering::SeqCst) {
                        break;
                    }
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                    if let Some(ref resp) = static_http_response {
                        let mut buf = [0u8; 2048];
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let _ = stream.read(&mut buf);
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                }
            });

            Self {
                addr,
                hits,
                stop,
                handle: Some(handle),
            }
        }

        fn base_url(&self) -> String {
            format!("http://{}", self.addr)
        }

        fn hits(&self) -> usize {
            self.hits.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl Drop for CountingTcpServer {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = std::net::TcpStream::connect(self.addr);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn seed_joined_wallet_with_note(dir: &Path, fed_id: Hash32, guardian_url: String) -> Wallet {
        let (mut wallet, _) = Wallet::init(dir, Network::Devnet, None, None).unwrap();
        let info = FederationInfo {
            federation_id: fed_id,
            network: Network::Devnet,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            status: scruple_cash_core::FederationStatus::Active,
            migration_target_fed_id: None,
            migration_deadline_unix: None,
            custody: scruple_cash_core::CustodyConfig {
                mode: CustodyMode::SingleNodeDev,
                threshold: 1,
                guardians_total: 1,
                guardians: Vec::new(),
                cold_vault_addrs: Vec::new(),
                hot_pool_addrs: Vec::new(),
                hot_pool_cap_grains: 0,
                hot_hourly_rate_limit_grains: 0,
                hot_daily_rate_limit_grains: 0,
                hot_refill_threshold_grains: 0,
            },
            trees: scruple_cash_core::TreesInfo {
                active_tree_id: 0,
                retired_trees: Vec::new(),
            },
            fees: scruple_cash_core::FeePolicy {
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 1_000,
            },
            limits: scruple_cash_core::MintLimits {
                min_mint_grains: 1_000,
                max_mint_grains: 100_000_000,
                min_melt_grains: 1_000,
                max_melt_grains: 100_000_000,
                max_stark_proof_bytes: 65_536,
                max_total_deposits_grains: None,
            },
            l1_policy: scruple_cash_core::L1Policy {
                standard_confirmations: 1,
                fast_confirmations: None,
                fast_mint_max_grains: 0,
                melt_batch_interval_secs: 60,
                melt_timeout_secs: 3600,
                late_deposit_monitor_secs: 3600,
            },
            epoch_id: 1,
            epoch_timestamp: 1_800_000_000,
            bft_epoch_seq: Some(0),
            supported_lock_tags: vec![],
            htlc_preimage_disclosure: false,
        };
        wallet.data.federations.insert(
            hex::encode(fed_id),
            FederationRecord {
                info,
                guardian_urls: vec![guardian_url],
                soft_balance_cap_grains: DEFAULT_SOFT_BALANCE_CAP_GRAINS,
                cached_subtrees: BTreeMap::new(),
                last_attested_epoch_id: 1,
                last_attested_epoch_timestamp: 1_800_000_000,
            },
        );
        wallet.data.notes.push(WalletNote {
            id: "note_test_0".into(),
            fed_id,
            tree_id: 0,
            leaf_index: 0,
            amount: 100_000,
            lock_hash: BEARER_LOCK_HASH,
            lock_desc: None,
            secret: [0x55u8; 32],
            hd_counter: Some(0),
            state: WalletNoteState::Unspent,
            cached_path: None,
            cached_anchor_root: None,
        });
        wallet.save().unwrap();
        wallet
    }

    fn assert_no_send_side_effects(
        wallet: &Wallet,
        dir: &Path,
        fed_id: &Hash32,
        server: &CountingTcpServer,
    ) {
        assert_eq!(
            server.hits(),
            0,
            "oversized token field must reject before any network call"
        );
        assert_eq!(wallet.data().counters.peek(fed_id, 0), 0);
        assert_eq!(wallet.data().send_counters.peek(fed_id, 0), 0);
        assert!(wallet.data().pending_sends.is_empty());
        assert_eq!(wallet.data().notes[0].state, WalletNoteState::Unspent);

        let reopened = Wallet::open(dir, Network::Devnet, None).unwrap();
        assert_eq!(reopened.data().counters.peek(fed_id, 0), 0);
        assert_eq!(reopened.data().send_counters.peek(fed_id, 0), 0);
        assert!(reopened.data().pending_sends.is_empty());
        assert_eq!(reopened.data().notes[0].state, WalletNoteState::Unspent);
    }

    #[tokio::test]
    async fn send_accepts_exact_256_byte_memo_boundary_and_matches_token_v1() {
        let dir = tempfile::tempdir().unwrap();
        let fed_id = [0x61u8; 32];
        let server = CountingTcpServer::start(None);
        let mut wallet = seed_joined_wallet_with_note(dir.path(), fed_id, server.base_url());

        // Exact 256-byte ASCII memo passes upfront validation (reaches network sync).
        let exact_ascii = "m".repeat(MAX_MEMO_LEN);
        assert_eq!(exact_ascii.len(), MAX_MEMO_LEN);
        assert!(wallet
            .validate_send_token_fields(&fed_id, 10_000, &exact_ascii)
            .is_ok());
        let err = wallet
            .send(&fed_id, 10_000, &exact_ascii)
            .await
            .unwrap_err();
        assert!(
            matches!(err, WalletError::Transport(_)),
            "expected Transport after passing memo validation, got {err}"
        );
        assert!(
            server.hits() > 0,
            "exact 256-byte memo must pass validation and proceed to sync"
        );

        // Exact 256-byte multibyte UTF-8 memo (64 x 4-byte emoji = 256 UTF-8 bytes) also passes.
        let exact_utf8 = "🎉".repeat(64);
        assert_eq!(exact_utf8.chars().count(), 64);
        assert_eq!(exact_utf8.len(), MAX_MEMO_LEN);
        assert!(wallet
            .validate_send_token_fields(&fed_id, 10_000, &exact_utf8)
            .is_ok());

        // On an unjoined federation, exact 256-byte memo passes validation and fails with UnknownFederation.
        let err = wallet
            .send(&[0x99u8; 32], 10_000, &exact_ascii)
            .await
            .unwrap_err();
        assert!(matches!(err, WalletError::UnknownFederation(_)), "{err}");
    }

    #[tokio::test]
    async fn send_rejects_257_byte_ascii_memo_before_counter_wal_or_network() {
        let dir = tempfile::tempdir().unwrap();
        let fed_id = [0x62u8; 32];
        let server = CountingTcpServer::start(None);
        let mut wallet = seed_joined_wallet_with_note(dir.path(), fed_id, server.base_url());

        let oversized = "m".repeat(MAX_MEMO_LEN + 1);
        assert_eq!(oversized.len(), 257);

        let err = wallet.send(&fed_id, 10_000, &oversized).await.unwrap_err();
        assert!(matches!(err, WalletError::InvalidArgument(_)), "{err}");
        assert!(err.to_string().contains("257"), "{err}");
        assert!(err.to_string().contains("256"), "{err}");
        assert_no_send_side_effects(&wallet, dir.path(), &fed_id, &server);

        let p2pk = LockDescriptor::P2pk(scruple_cash_core::P2pkLock {
            receiver_pk: wallet.sqisign_pubkey(),
            locktime: 0,
            refund_pk: [0u8; PK_LEN],
        });
        let err = wallet
            .send_with_lock(&fed_id, 10_000, &oversized, Some(p2pk))
            .await
            .unwrap_err();
        assert!(matches!(err, WalletError::InvalidArgument(_)), "{err}");
        assert_no_send_side_effects(&wallet, dir.path(), &fed_id, &server);
    }

    #[tokio::test]
    async fn send_rejects_multibyte_utf8_memo_under_256_chars_but_over_256_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let fed_id = [0x63u8; 32];
        let server = CountingTcpServer::start(None);
        let mut wallet = seed_joined_wallet_with_note(dir.path(), fed_id, server.base_url());

        // 65 four-byte emoji = 65 chars (< 256) but 260 UTF-8 bytes (> 256).
        let emoji_memo = "🎉".repeat(65);
        assert_eq!(emoji_memo.chars().count(), 65);
        assert_eq!(emoji_memo.len(), 260);
        let err = wallet.send(&fed_id, 10_000, &emoji_memo).await.unwrap_err();
        assert!(matches!(err, WalletError::InvalidArgument(_)), "{err}");
        assert!(err.to_string().contains("260"), "{err}");
        assert_no_send_side_effects(&wallet, dir.path(), &fed_id, &server);

        // 255 ASCII bytes + one 2-byte char = 256 chars (== 256) but 257 UTF-8 bytes (> 256).
        let mixed_memo = format!("{}é", "a".repeat(255));
        assert_eq!(mixed_memo.chars().count(), 256);
        assert_eq!(mixed_memo.len(), 257);
        let err = wallet.send(&fed_id, 10_000, &mixed_memo).await.unwrap_err();
        assert!(matches!(err, WalletError::InvalidArgument(_)), "{err}");
        assert!(err.to_string().contains("257"), "{err}");
        assert_no_send_side_effects(&wallet, dir.path(), &fed_id, &server);
    }

    #[tokio::test]
    async fn send_and_htlc_reject_oversized_gateway_url_before_counter_wal_or_network() {
        let dir = tempfile::tempdir().unwrap();
        let fed_id = [0x64u8; 32];
        let server = CountingTcpServer::start(None);
        let base = server.base_url();

        // Exact 256-byte gateway URL passes validation.
        let exact_url = format!("{base}/{}", "u".repeat(MAX_URL_LEN - base.len() - 1));
        assert_eq!(exact_url.len(), MAX_URL_LEN);
        let wallet_ok = seed_joined_wallet_with_note(dir.path(), fed_id, exact_url);
        assert!(wallet_ok
            .validate_send_token_fields(&fed_id, 10_000, "")
            .is_ok());

        // 257-byte gateway URL is rejected upfront across send, send_with_lock, and htlc_create_note.
        let dir_bad = tempfile::tempdir().unwrap();
        let bad_url = format!("{base}/{}", "u".repeat(MAX_URL_LEN - base.len()));
        assert_eq!(bad_url.len(), MAX_URL_LEN + 1);
        let mut wallet = seed_joined_wallet_with_note(dir_bad.path(), fed_id, bad_url);

        let err = wallet.send(&fed_id, 10_000, "").await.unwrap_err();
        assert!(matches!(err, WalletError::InvalidArgument(_)), "{err}");
        assert!(err.to_string().contains("257"), "{err}");
        assert_no_send_side_effects(&wallet, dir_bad.path(), &fed_id, &server);

        let p2pk = LockDescriptor::P2pk(scruple_cash_core::P2pkLock {
            receiver_pk: wallet.sqisign_pubkey(),
            locktime: 0,
            refund_pk: [0u8; PK_LEN],
        });
        let err = wallet
            .send_with_lock(&fed_id, 10_000, "", Some(p2pk))
            .await
            .unwrap_err();
        assert!(matches!(err, WalletError::InvalidArgument(_)), "{err}");
        assert_no_send_side_effects(&wallet, dir_bad.path(), &fed_id, &server);

        let err = wallet
            .htlc_create_note(
                &fed_id,
                10_000,
                [0x11u8; 32],
                wallet.sqisign_pubkey(),
                600,
                "",
            )
            .await
            .unwrap_err();
        assert!(matches!(err, WalletError::InvalidArgument(_)), "{err}");
        assert_no_send_side_effects(&wallet, dir_bad.path(), &fed_id, &server);
    }

    #[tokio::test]
    async fn htlc_create_note_rejects_oversized_memo_upfront_before_sync() {
        let dir = tempfile::tempdir().unwrap();
        let fed_id = [0x65u8; 32];
        let server = CountingTcpServer::start(None);
        let mut wallet = seed_joined_wallet_with_note(dir.path(), fed_id, server.base_url());
        let receiver_pk = wallet.sqisign_pubkey();

        // 257-byte ASCII memo rejected before sync_notes_and_federation.
        let oversized_ascii = "h".repeat(MAX_MEMO_LEN + 1);
        let err = wallet
            .htlc_create_note(
                &fed_id,
                10_000,
                [0x22u8; 32],
                receiver_pk,
                600,
                &oversized_ascii,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, WalletError::InvalidArgument(_)), "{err}");
        assert!(err.to_string().contains("257"), "{err}");
        assert_no_send_side_effects(&wallet, dir.path(), &fed_id, &server);

        // 86 three-byte CJK chars = 86 chars (< 256) but 258 UTF-8 bytes (> 256).
        let oversized_utf8 = "中".repeat(86);
        assert_eq!(oversized_utf8.chars().count(), 86);
        assert_eq!(oversized_utf8.len(), 258);
        let err = wallet
            .htlc_create_note(
                &fed_id,
                10_000,
                [0x22u8; 32],
                receiver_pk,
                600,
                &oversized_utf8,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, WalletError::InvalidArgument(_)), "{err}");
        assert!(err.to_string().contains("258"), "{err}");
        assert_no_send_side_effects(&wallet, dir.path(), &fed_id, &server);

        // Exact 256-byte memo passes upfront validation and reaches network sync.
        let exact_memo = "h".repeat(MAX_MEMO_LEN);
        let err = wallet
            .htlc_create_note(&fed_id, 10_000, [0x22u8; 32], receiver_pk, 600, &exact_memo)
            .await
            .unwrap_err();
        assert!(matches!(err, WalletError::Transport(_)), "{err}");
        assert!(server.hits() > 0);
    }

    #[tokio::test]
    async fn join_federation_rejects_oversized_guardian_url() {
        use fips204::traits::SerDes;

        // Direct boundary check on helper: 256 bytes accepted, 257 bytes rejected.
        let exact = format!("https://example.com/{}", "a".repeat(MAX_URL_LEN - 20));
        assert_eq!(exact.len(), MAX_URL_LEN);
        assert!(validate_guardian_url_lengths(&[exact]).is_ok());

        let too_long = format!("https://example.com/{}", "a".repeat(MAX_URL_LEN - 19));
        assert_eq!(too_long.len(), MAX_URL_LEN + 1);
        let err = validate_guardian_url_lengths(&[too_long]).unwrap_err();
        assert!(matches!(err, WalletError::InvalidFederation(_)), "{err}");

        // End-to-end join_federation check against a mock 1-of-1 `/v1/info` with a 257-byte URL.
        let (mldsa_pk, _mldsa_sk) = fips204::ml_dsa_65::try_keygen().unwrap();
        let (cold_pk, _) = derive_multisig_keypair(&[0x11u8; 64], 0, 0);
        let (hot_pk, _) = derive_multisig_keypair(&[0x11u8; 64], 1, 0);
        let guardian = scruple_cash_core::GuardianDescriptor {
            guardian_id: 0,
            name: "g0".into(),
            url: "http://127.0.0.1:3338".into(),
            mldsa65_pk: mldsa_pk.into_bytes().to_vec(),
            cold_master_pk: cold_pk,
            hot_master_pk: hot_pk,
        };
        let fed_id = scruple_cash_core::compute_federation_id(
            1,
            1,
            SUITE_PQ_STARK_BLAKE3,
            std::slice::from_ref(&guardian),
        )
        .unwrap();
        let info = FederationInfo {
            federation_id: fed_id,
            network: Network::Devnet,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            status: scruple_cash_core::FederationStatus::Active,
            migration_target_fed_id: None,
            migration_deadline_unix: None,
            custody: scruple_cash_core::CustodyConfig {
                mode: CustodyMode::SingleNodeDev,
                threshold: 1,
                guardians_total: 1,
                guardians: vec![guardian],
                cold_vault_addrs: Vec::new(),
                hot_pool_addrs: Vec::new(),
                hot_pool_cap_grains: 0,
                hot_hourly_rate_limit_grains: 0,
                hot_daily_rate_limit_grains: 0,
                hot_refill_threshold_grains: 0,
            },
            trees: scruple_cash_core::TreesInfo {
                active_tree_id: 0,
                retired_trees: Vec::new(),
            },
            fees: scruple_cash_core::FeePolicy {
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 1_000,
            },
            limits: scruple_cash_core::MintLimits {
                min_mint_grains: 1_000,
                max_mint_grains: 100_000_000,
                min_melt_grains: 1_000,
                max_melt_grains: 100_000_000,
                max_stark_proof_bytes: 65_536,
                max_total_deposits_grains: None,
            },
            l1_policy: scruple_cash_core::L1Policy {
                standard_confirmations: 1,
                fast_confirmations: None,
                fast_mint_max_grains: 0,
                melt_batch_interval_secs: 60,
                melt_timeout_secs: 3600,
                late_deposit_monitor_secs: 3600,
            },
            epoch_id: 1,
            epoch_timestamp: 1_800_000_000,
            bft_epoch_seq: Some(0),
            supported_lock_tags: vec![],
            htlc_preimage_disclosure: false,
        };
        let body = serde_json::to_string(&info).unwrap();
        let http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let server = CountingTcpServer::start(Some(http_resp));
        let base = server.base_url();
        let oversized_url = format!("{base}/{}", "g".repeat(MAX_URL_LEN - base.len()));
        assert_eq!(oversized_url.len(), MAX_URL_LEN + 1);

        let dir = tempfile::tempdir().unwrap();
        let (mut wallet, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
        let err = wallet
            .join_federation(std::slice::from_ref(&oversized_url), None)
            .await
            .unwrap_err();
        assert!(matches!(err, WalletError::InvalidFederation(_)), "{err}");
        assert!(err.to_string().contains("257"), "{err}");
        assert!(wallet.data().federations.is_empty());
        let reopened = Wallet::open(dir.path(), Network::Devnet, None).unwrap();
        assert!(reopened.data().federations.is_empty());
    }

    #[test]
    fn quorum_info_enforces_supported_lock_tags_agreement_and_rolling_upgrade_compat() {
        let legacy_honest = FederationInfo {
            federation_id: [0x77u8; 32],
            network: Network::Devnet,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            status: scruple_cash_core::FederationStatus::Active,
            migration_target_fed_id: None,
            migration_deadline_unix: None,
            custody: scruple_cash_core::CustodyConfig {
                mode: CustodyMode::FederatedXsl2Tiered,
                threshold: 3,
                guardians_total: 4,
                guardians: (0u8..4)
                    .map(|id| scruple_cash_core::GuardianDescriptor {
                        guardian_id: id,
                        name: format!("g{id}"),
                        url: format!("https://g{id}.example.com"),
                        mldsa65_pk: vec![id + 1; 32],
                        cold_master_pk: [id + 10; PK_LEN],
                        hot_master_pk: [id + 20; PK_LEN],
                    })
                    .collect(),
                cold_vault_addrs: vec!["dxsl1z_cold".into()],
                hot_pool_addrs: vec!["dxsl1z_hot".into()],
                hot_pool_cap_grains: 1_000_000,
                hot_hourly_rate_limit_grains: 100_000,
                hot_daily_rate_limit_grains: 500_000,
                hot_refill_threshold_grains: 50_000,
            },
            trees: scruple_cash_core::TreesInfo {
                active_tree_id: 0,
                retired_trees: vec![],
            },
            fees: scruple_cash_core::FeePolicy {
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 1_000,
            },
            limits: scruple_cash_core::MintLimits {
                min_mint_grains: 1_000,
                max_mint_grains: 100_000_000,
                min_melt_grains: 1_000,
                max_melt_grains: 100_000_000,
                max_stark_proof_bytes: 65_536,
                max_total_deposits_grains: None,
            },
            l1_policy: scruple_cash_core::L1Policy {
                standard_confirmations: 1,
                fast_confirmations: None,
                fast_mint_max_grains: 0,
                melt_batch_interval_secs: 60,
                melt_timeout_secs: 3600,
                late_deposit_monitor_secs: 3600,
            },
            epoch_id: 1,
            epoch_timestamp: 1_800_000_000,
            bft_epoch_seq: Some(1),
            supported_lock_tags: vec![],
            htlc_preimage_disclosure: false,
        };

        let mut upgraded_disabled = legacy_honest.clone();
        upgraded_disabled.supported_lock_tags = vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC];

        let mut sha256_enabled = legacy_honest.clone();
        sha256_enabled.supported_lock_tags =
            vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256];

        // 1. Mixed legacy ([]) + upgraded-disabled ([1, 2]) guardians agree on effective [1, 2].
        let rolling = try_extract_quorum_info(&[
            legacy_honest.clone(),
            legacy_honest.clone(),
            upgraded_disabled.clone(),
            sha256_enabled.clone(),
        ])
        .expect("3-of-4 rolling-upgrade quorum should agree on [1, 2]");
        assert!(!rolling.supports_lock_tag(LOCK_TAG_HTLC_SHA256));

        // 2. Single Byzantine guardian advertising [1, 2, 3] cannot form quorum with 2 disabled.
        assert!(try_extract_quorum_info(&[
            sha256_enabled.clone(),
            upgraded_disabled.clone(),
            upgraded_disabled.clone(),
        ])
        .is_none());

        // 3. Once >= 3 guardians enable 0x03, quorum advertises 0x03.
        let enabled = try_extract_quorum_info(&[
            upgraded_disabled.clone(),
            sha256_enabled.clone(),
            sha256_enabled.clone(),
            sha256_enabled,
        ])
        .expect("3-of-4 enabled quorum should agree on [1, 2, 3]");
        assert!(enabled.supports_lock_tag(LOCK_TAG_HTLC_SHA256));

        // 4. `htlc_preimage_disclosure` capability quorum & rolling-upgrade behavior:
        let mut disclosed = upgraded_disabled.clone();
        disclosed.htlc_preimage_disclosure = true;

        // 4a. Mixed rolling upgrade (2 old + 2 new) STILL reaches /v1/info quorum without error,
        //     safely reporting `htlc_preimage_disclosure = false` until >= M guardians upgrade.
        let mixed = try_extract_quorum_info(&[
            upgraded_disabled.clone(),
            upgraded_disabled.clone(),
            disclosed.clone(),
            disclosed.clone(),
        ])
        .expect("2-of-4 rolling upgrade must still reach /v1/info quorum");
        assert!(!mixed.htlc_preimage_disclosure);

        // 4b. Single Byzantine guardian spoofing `true` with 2 old guardians (1 remaining) can
        //     early-exit with `false` (1 + 1 < 3).
        let spoofed = try_extract_quorum_info_with_remaining(
            &[
                disclosed.clone(),
                upgraded_disabled.clone(),
                upgraded_disabled.clone(),
            ],
            1,
        )
        .expect("1 spoofed + 2 old cannot reach threshold 3");
        assert!(!spoofed.htlc_preimage_disclosure);

        // 4c. 2 upgraded + 1 old with 1 guardian still in flight MUST NOT early-exit as `false`
        //     because the 4th guardian can still tip quorum to `true`.
        assert!(try_extract_quorum_info_with_remaining(
            &[
                disclosed.clone(),
                disclosed.clone(),
                upgraded_disabled.clone(),
            ],
            1,
        )
        .is_none());

        // 4d. Once the 3rd upgraded guardian responds, quorum advertises `true`.
        let quorum_disclosed = try_extract_quorum_info_with_remaining(
            &[
                disclosed.clone(),
                disclosed.clone(),
                upgraded_disabled,
                disclosed,
            ],
            0,
        )
        .expect("3-of-4 upgraded guardians must advertise htlc_preimage_disclosure");
        assert!(quorum_disclosed.htlc_preimage_disclosure);
    }

    #[test]
    fn sip_0003_sub_seed_provisioning_isolation_and_primary_only_rules() {
        // Vector B zero-entropy 24-word mnemonic from SIP-0003 §3.6.
        let phrase = format!("{}art", "abandon ".repeat(23));
        const VECTOR_B_SLOT_1: &str = "xslsubAAQEAAADdpX_NsIenK_CIWQ_HLRGyCgtodNE-VFvfCY84YGHNXLWcRfBX9mbMQwZggJTZOcRZyI6kpfeihbg7KWuUha0QA87XVQ";

        let primary_dir = tempfile::tempdir().unwrap();
        let mut primary = Wallet::from_mnemonic(
            primary_dir.path(),
            Network::Devnet,
            &phrase,
            Some("primary-pass".into()),
            None,
        )
        .unwrap();
        assert!(!primary.is_sub_seed());
        assert_eq!(primary.subseed_index(), None);
        assert_eq!(primary.mnemonic_opt(), Some(phrase.as_str()));
        // Imported primary wallets start unconfirmed and refuse sequential provisioning until confirmed.
        assert!(!primary.is_subseed_allocation_confirmed());
        assert!(matches!(
            primary.provision_next_sub_seed(Some("blocked".into())),
            Err(WalletError::InvalidArgument(_))
        ));
        assert!(matches!(
            primary.confirm_next_subseed_index(0),
            Err(WalletError::Core(CoreError::InvalidSubSeedIndex(0)))
        ));
        assert_eq!(primary.confirm_next_subseed_index(1).unwrap(), 1);
        assert!(primary.is_subseed_allocation_confirmed());

        // Index 0 is strictly rejected.
        assert!(matches!(
            primary.derive_sub_seed_token(0),
            Err(WalletError::Core(CoreError::InvalidSubSeedIndex(0)))
        ));
        assert!(matches!(
            primary.set_sub_seed_status(0, SubSeedSlotStatus::Retired, None),
            Err(WalletError::Core(CoreError::InvalidSubSeedIndex(0)))
        ));

        // Explicit slot 1 derivation matches SIP-0003 Vector B bit-for-bit, persists slot 1,
        // and advances next_subseed_index to 2 so sequential allocation never hands out slot 1 again.
        let tok1 = primary.derive_sub_seed_token(1).unwrap();
        assert_eq!(tok1.as_str(), VECTOR_B_SLOT_1);
        assert_eq!(primary.next_subseed_index(), 2);
        // Re-exporting an already-ACTIVE slot returns the identical token without moving next_subseed_index backwards.
        assert_eq!(
            primary.derive_sub_seed_token(1).unwrap().as_str(),
            VECTOR_B_SLOT_1
        );
        assert_eq!(primary.next_subseed_index(), 2);

        // Sequential allocation skips recorded slot 1 and hands out slot 2!
        let (idx2, tok2) = primary
            .provision_next_sub_seed(Some("mobile-phone".into()))
            .unwrap();
        assert_eq!(idx2, 2);
        assert_ne!(tok1.as_str(), tok2.as_str());
        assert_eq!(primary.next_subseed_index(), 3);

        // Marking slot 4 compromised advances next_subseed_index to 5 so slot 4 is never reused.
        let rec4 = primary
            .set_sub_seed_status(4, SubSeedSlotStatus::Compromised, Some("lost-vps".into()))
            .unwrap();
        assert_eq!(rec4.status, SubSeedSlotStatus::Compromised);
        assert_eq!(rec4.label, "lost-vps");
        assert_eq!(primary.next_subseed_index(), 5);
        let (idx5, _tok5) = primary.provision_next_sub_seed(None).unwrap();
        assert_eq!(idx5, 5);

        // Metadata survives reopen (and contains no derived sub-seed secrets).
        let primary_pk = primary.sqisign_pubkey();
        drop(primary);
        let reopened_primary = Wallet::open(
            primary_dir.path(),
            Network::Devnet,
            Some("primary-pass".into()),
        )
        .unwrap();
        assert_eq!(reopened_primary.sqisign_pubkey(), primary_pk);
        assert!(reopened_primary.is_subseed_allocation_confirmed());
        assert_eq!(reopened_primary.provisioned_subseeds().len(), 4);
        assert_eq!(reopened_primary.next_subseed_index(), 6);

        // Initialize sub-seed wallets for slots 1 & 2.
        let sub1_dir = tempfile::tempdir().unwrap();
        let sub2_dir = tempfile::tempdir().unwrap();
        let mut sub1 = Wallet::from_sub_seed(
            sub1_dir.path(),
            Network::Devnet,
            tok1.as_str(),
            None,
            Some(1_000_000),
        )
        .unwrap();
        let sub2 = Wallet::from_sub_seed(
            sub2_dir.path(),
            Network::Devnet,
            tok2.as_str(),
            Some("sub2-pass".into()),
            None,
        )
        .unwrap();

        assert!(sub1.is_sub_seed());
        assert_eq!(sub1.subseed_index(), Some(1));
        assert_eq!(sub1.mnemonic_opt(), None);
        assert_eq!(sub1.mnemonic(), "");
        assert!(sub2.is_sub_seed());
        assert_eq!(sub2.subseed_index(), Some(2));
        assert_eq!(sub2.mnemonic_opt(), None);

        // Key-space isolation: primary, slot 1, and slot 2 all derive distinct SQIsign pubkeys.
        let sub1_pk = sub1.sqisign_pubkey();
        let sub2_pk = sub2.sqisign_pubkey();
        assert_ne!(primary_pk, sub1_pk);
        assert_ne!(primary_pk, sub2_pk);
        assert_ne!(sub1_pk, sub2_pk);

        // On-disk sub-seed wallet JSON MUST NEVER contain the master mnemonic.
        let sub1_raw = std::fs::read_to_string(sub1.store.path()).unwrap();
        assert!(!sub1_raw.contains("abandon"));
        assert!(!sub1_raw.contains("\"mnemonic\""));

        // SIP-0003 §3.2 / §3.5: sub-seed wallets MUST refuse deriving or provisioning nested sub-seeds.
        assert!(!sub1.is_subseed_allocation_confirmed());
        assert!(matches!(
            sub1.confirm_next_subseed_index(1),
            Err(WalletError::InvalidArgument(_))
        ));
        assert!(matches!(
            sub1.derive_sub_seed_token(1),
            Err(WalletError::InvalidArgument(_))
        ));
        assert!(matches!(
            sub1.provision_next_sub_seed(Some("nested".into())),
            Err(WalletError::InvalidArgument(_))
        ));
        assert!(matches!(
            sub1.set_sub_seed_status(1, SubSeedSlotStatus::Retired, None),
            Err(WalletError::InvalidArgument(_))
        ));

        // Refuses overwriting existing sub-seed wallet (even with the same token).
        let before = std::fs::read(sub1.store.path()).unwrap();
        drop(sub1);
        assert!(matches!(
            Wallet::from_sub_seed(sub1_dir.path(), Network::Devnet, tok1.as_str(), None, None),
            Err(WalletError::Storage(_))
        ));
        assert!(matches!(
            Wallet::from_sub_seed(sub1_dir.path(), Network::Devnet, tok2.as_str(), None, None),
            Err(WalletError::Storage(_))
        ));
        assert_eq!(
            std::fs::read(sub1_dir.path().join("wallet.json")).unwrap(),
            before
        );

        // Reopen preserves identical sub-seed identity & SQIsign pubkey.
        let reopened_sub1 = Wallet::open(sub1_dir.path(), Network::Devnet, None).unwrap();
        assert!(reopened_sub1.is_sub_seed());
        assert_eq!(reopened_sub1.subseed_index(), Some(1));
        assert_eq!(reopened_sub1.sqisign_pubkey(), sub1_pk);

        // Strict §3.4 rejection on `from_sub_seed`: refuses mnemonic, hex, whitespace, bad checksum.
        let bad_dir = tempfile::tempdir().unwrap();
        for invalid in [
            phrase.as_str(),
            &"11".repeat(64),
            &format!(" {}", tok1.as_str()),
            &format!("{}\n", tok1.as_str()),
            "scashA_not_a_subseed",
        ] {
            let err = Wallet::from_sub_seed(bad_dir.path(), Network::Devnet, invalid, None, None);
            assert!(matches!(
                err,
                Err(WalletError::Core(CoreError::InvalidSubSeedToken(_)))
            ));
            // Never echo secret input in error message.
            let msg = err.err().unwrap().to_string();
            assert!(!msg.contains(tok1.as_str()));
            assert!(!msg.contains("abandon"));
        }
        assert!(!bad_dir.path().join("wallet.json").exists());
    }

    #[test]
    fn sip_0003_explicit_index_derivation_records_slot_and_prevents_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let (mut primary, _phrase) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
        assert!(primary.is_subseed_allocation_confirmed());
        assert_eq!(primary.next_subseed_index(), 1);

        // Explicit-index derivation persists slot metadata and advances next_subseed_index.
        let tok1 = primary.derive_sub_seed_token(1).unwrap();
        assert_eq!(primary.next_subseed_index(), 2);
        let slots = primary.provisioned_subseeds();
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].subseed_index, 1);
        assert_eq!(slots[0].status, SubSeedSlotStatus::Active);

        // Subsequent sequential provisioning MUST NOT hand out slot 1 again.
        let (idx2, tok2) = primary
            .provision_next_sub_seed(Some("phone".into()))
            .unwrap();
        assert_eq!(idx2, 2);
        assert_ne!(tok1.as_str(), tok2.as_str());
        assert_eq!(primary.next_subseed_index(), 3);

        // Re-exporting an already-Active slot succeeds without altering its label or rolling back next_subseed_index.
        let tok2_again = primary.derive_sub_seed_token(2).unwrap();
        assert_eq!(tok2_again.as_str(), tok2.as_str());
        assert_eq!(primary.next_subseed_index(), 3);
        let rec2 = primary
            .provisioned_subseeds()
            .into_iter()
            .find(|r| r.subseed_index == 2)
            .unwrap();
        assert_eq!(rec2.label, "phone");

        // Explicit derivation of a higher slot advances next_subseed_index past it and persists across reopen.
        let _tok5 = primary.derive_sub_seed_token(5).unwrap();
        assert_eq!(primary.next_subseed_index(), 6);
        drop(primary);

        let mut reopened = Wallet::open(dir.path(), Network::Devnet, None).unwrap();
        assert_eq!(reopened.next_subseed_index(), 6);
        let (idx6, _) = reopened.provision_next_sub_seed(None).unwrap();
        assert_eq!(idx6, 6);

        // Explicit derivation MUST refuse Retired and Compromised slots.
        reopened
            .set_sub_seed_status(1, SubSeedSlotStatus::Retired, None)
            .unwrap();
        reopened
            .set_sub_seed_status(2, SubSeedSlotStatus::Compromised, None)
            .unwrap();
        assert!(matches!(
            reopened.derive_sub_seed_token(1),
            Err(WalletError::InvalidArgument(_))
        ));
        assert!(matches!(
            reopened.derive_sub_seed_token(2),
            Err(WalletError::InvalidArgument(_))
        ));
    }

    #[tokio::test]
    async fn sip_0003_slot_status_transitions_are_monotonic_and_compromised_remains_sweepable() {
        let dir = tempfile::tempdir().unwrap();
        let (mut primary, phrase) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
        let (idx1, _) = primary
            .provision_next_sub_seed(Some("laptop".into()))
            .unwrap();
        let (idx2, _) = primary.provision_next_sub_seed(Some("vps".into())).unwrap();
        assert_eq!((idx1, idx2), (1, 2));

        // Active -> Active (label update) is allowed.
        let r = primary
            .set_sub_seed_status(1, SubSeedSlotStatus::Active, Some("laptop-renamed".into()))
            .unwrap();
        assert_eq!(r.status, SubSeedSlotStatus::Active);
        assert_eq!(r.label, "laptop-renamed");

        // Active -> Retired -> Retired (idempotent) is allowed.
        let r = primary
            .set_sub_seed_status(1, SubSeedSlotStatus::Retired, None)
            .unwrap();
        assert_eq!(r.status, SubSeedSlotStatus::Retired);
        let r = primary
            .set_sub_seed_status(1, SubSeedSlotStatus::Retired, Some("decommissioned".into()))
            .unwrap();
        assert_eq!(r.status, SubSeedSlotStatus::Retired);
        assert_eq!(r.label, "decommissioned");

        // Retired -> Active MUST be rejected (cannot reactivate).
        assert!(matches!(
            primary.set_sub_seed_status(1, SubSeedSlotStatus::Active, Some("reactivate".into())),
            Err(WalletError::InvalidArgument(_))
        ));
        // Label and status must remain unchanged after rejected transition.
        let rec1 = primary
            .provisioned_subseeds()
            .into_iter()
            .find(|r| r.subseed_index == 1)
            .unwrap();
        assert_eq!(rec1.status, SubSeedSlotStatus::Retired);
        assert_eq!(rec1.label, "decommissioned");

        // Retired -> Compromised escalation is allowed.
        let r = primary
            .set_sub_seed_status(1, SubSeedSlotStatus::Compromised, Some("key-leaked".into()))
            .unwrap();
        assert_eq!(r.status, SubSeedSlotStatus::Compromised);

        // Active -> Compromised -> Compromised (idempotent) is allowed.
        let r = primary
            .set_sub_seed_status(2, SubSeedSlotStatus::Compromised, Some("stolen".into()))
            .unwrap();
        assert_eq!(r.status, SubSeedSlotStatus::Compromised);
        let r = primary
            .set_sub_seed_status(2, SubSeedSlotStatus::Compromised, None)
            .unwrap();
        assert_eq!(r.status, SubSeedSlotStatus::Compromised);

        // Compromised -> Active and Compromised -> Retired MUST BOTH be rejected.
        assert!(matches!(
            primary.set_sub_seed_status(2, SubSeedSlotStatus::Active, Some("undo".into())),
            Err(WalletError::InvalidArgument(_))
        ));
        assert!(matches!(
            primary.set_sub_seed_status(2, SubSeedSlotStatus::Retired, None),
            Err(WalletError::InvalidArgument(_))
        ));
        let rec2 = primary
            .provisioned_subseeds()
            .into_iter()
            .find(|r| r.subseed_index == 2)
            .unwrap();
        assert_eq!(rec2.status, SubSeedSlotStatus::Compromised);
        assert_eq!(rec2.label, "stolen");

        // Per SIP-0003 §3.5 #4, compromised slots remain sweepable via `restore_sub_seed_from_mnemonic`.
        let sweep_dir = tempfile::tempdir().unwrap();
        let (swept, summaries) = Wallet::restore_sub_seed_from_mnemonic(
            sweep_dir.path(),
            Network::Devnet,
            &phrase,
            2,
            None,
            &[],
            None,
        )
        .await
        .unwrap();
        assert!(swept.is_sub_seed());
        assert_eq!(swept.subseed_index(), Some(2));
        assert!(summaries.is_empty());
    }

    #[tokio::test]
    async fn sip_0003_restored_and_imported_primary_requires_slot_index_confirmation() {
        let init_dir = tempfile::tempdir().unwrap();
        let (mut init_primary, phrase) =
            Wallet::init(init_dir.path(), Network::Devnet, None, None).unwrap();
        assert!(init_primary.is_subseed_allocation_confirmed());
        let (idx1, _) = init_primary.provision_next_sub_seed(None).unwrap();
        assert_eq!(idx1, 1);

        // 1. `Wallet::from_mnemonic` refuses `provision_next_sub_seed` until confirmed, even across reopen.
        let import_dir = tempfile::tempdir().unwrap();
        let mut imported =
            Wallet::from_mnemonic(import_dir.path(), Network::Devnet, &phrase, None, None).unwrap();
        assert!(!imported.is_subseed_allocation_confirmed());
        assert!(matches!(
            imported.provision_next_sub_seed(Some("collision".into())),
            Err(WalletError::InvalidArgument(_))
        ));
        drop(imported);

        let mut reopened_import = Wallet::open(import_dir.path(), Network::Devnet, None).unwrap();
        assert!(!reopened_import.is_subseed_allocation_confirmed());
        assert!(matches!(
            reopened_import.provision_next_sub_seed(None),
            Err(WalletError::InvalidArgument(_))
        ));
        assert!(matches!(
            reopened_import.confirm_next_subseed_index(0),
            Err(WalletError::Core(CoreError::InvalidSubSeedIndex(0)))
        ));
        assert_eq!(reopened_import.confirm_next_subseed_index(3).unwrap(), 3);
        assert!(reopened_import.is_subseed_allocation_confirmed());
        assert_eq!(reopened_import.next_subseed_index(), 3);
        // Monotonic: confirming a lower value must never move next_subseed_index backward.
        assert_eq!(reopened_import.confirm_next_subseed_index(1).unwrap(), 3);
        let (next_idx, _) = reopened_import.provision_next_sub_seed(None).unwrap();
        assert_eq!(next_idx, 3);
        drop(reopened_import);

        let reopened_after_confirm =
            Wallet::open(import_dir.path(), Network::Devnet, None).unwrap();
        assert!(reopened_after_confirm.is_subseed_allocation_confirmed());
        assert_eq!(reopened_after_confirm.next_subseed_index(), 4);

        // 2. `Wallet::restore_from_mnemonic` (new wallet dir) also refuses provisioning until confirmed.
        let restore_dir = tempfile::tempdir().unwrap();
        let (mut restored, summaries) = Wallet::restore_from_mnemonic(
            restore_dir.path(),
            Network::Devnet,
            &phrase,
            None,
            &[],
            None,
        )
        .await
        .unwrap();
        assert!(summaries.is_empty());
        assert!(!restored.is_subseed_allocation_confirmed());
        assert!(matches!(
            restored.provision_next_sub_seed(None),
            Err(WalletError::InvalidArgument(_))
        ));
        assert_eq!(restored.confirm_next_subseed_index(5).unwrap(), 5);
        assert!(restored.is_subseed_allocation_confirmed());
        let (restored_idx, _) = restored.provision_next_sub_seed(None).unwrap();
        assert_eq!(restored_idx, 5);
    }
}
