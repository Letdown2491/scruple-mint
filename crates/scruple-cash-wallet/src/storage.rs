//! Persistent multi-federation wallet storage with monotonic HD counters per
//! `(federation_id, tree_id)`, write-ahead pending records (`PendingSend`, `PendingMelt`,
//! `PendingReceive`, `PendingMint`), `fsync`-hardened atomic on-disk writes, and Argon2id +
//! ChaCha20-Poly1305 passphrase encryption.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use scruple_cash_core::serde_hex::{hex32, hex32_vec, opt_hex32, opt_hex_bytes};
use scruple_cash_core::{
    compute_commitment, compute_note_id, compute_nullifier, mnemonic_to_master_seed,
    parse_mnemonic_24, CoreError, FederationInfo, Hash32, MeltState, MerklePath,
    MerkleSubtreeResponse, MintQuote, MonotonicCounterTracker, Network, Note, RecoveryHintEnvelope,
    SwapResponse, SUBSEED_LEN,
};

use crate::error::{WalletError, WalletResult};

/// Default wallet data filename inside `--wallet-dir`.
pub const WALLET_STATE_FILE: &str = "wallet.json";
/// Lock file that keeps a wallet folder to one user at a time (see [`WalletDirLock`]).
pub const WALLET_LOCK_FILE: &str = "wallet.lock";

/// Default per-federation soft balance cap (100 XSL = 10,000,000,000 grains) per SIP-0002 §2.
pub const DEFAULT_SOFT_BALANCE_CAP_GRAINS: u64 = 10_000_000_000;

/// Legacy BLAKE3 KDF rounds (read-only backward compatibility for pre-Argon2id encrypted wallets).
const LEGACY_WALLET_KDF_ROUNDS: u32 = 4_096;

/// OWASP-recommended interactive Argon2id parameters (19 MiB RAM, 2 iterations, 1 lane, 32-byte key).
const ARGON2_M_COST_KIB: u32 = 19_456;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;

/// Lifecycle state of a tracked note in the wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WalletNoteState {
    Unspent,
    PendingSend { request_id: String },
    PendingMelt { quote_id: String },
    Spent,
}

/// Persisted eCash note owned by the wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletNote {
    pub id: String,
    #[serde(with = "hex32")]
    pub fed_id: Hash32,
    pub tree_id: u32,
    pub leaf_index: u32,
    pub amount: u64,
    #[serde(with = "hex32")]
    pub lock_hash: Hash32,
    #[serde(default, with = "opt_hex_bytes")]
    pub lock_desc: Option<Vec<u8>>,
    #[serde(with = "hex32")]
    pub secret: Hash32,
    /// `Some(counter)` for deterministic `scruple-ecash-hd-v1` seed-derived notes.
    pub hd_counter: Option<u32>,
    pub state: WalletNoteState,
    #[serde(default)]
    pub cached_path: Option<MerklePath>,
    #[serde(default, with = "opt_hex32")]
    pub cached_anchor_root: Option<Hash32>,
}

impl WalletNote {
    pub fn to_core_note(&self) -> WalletResult<Note> {
        Ok(Note::new(
            self.fed_id,
            self.tree_id,
            self.amount,
            self.lock_hash,
            self.secret,
        )?)
    }

    pub fn note_id(&self) -> Hash32 {
        compute_note_id(&self.secret)
    }

    pub fn commitment(&self) -> WalletResult<Hash32> {
        Ok(compute_commitment(
            &self.fed_id,
            self.tree_id,
            self.amount,
            &self.lock_hash,
            &self.note_id(),
        )?)
    }

    pub fn nullifier(&self) -> WalletResult<Hash32> {
        let cm = self.commitment()?;
        Ok(compute_nullifier(
            &self.fed_id,
            self.tree_id,
            &cm,
            &self.secret,
        ))
    }
}

/// Pending output note (change or Path-B refund) held locally until an L1 melt confirms or refunds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOutputNote {
    #[serde(with = "hex32")]
    pub fed_id: Hash32,
    pub tree_id: u32,
    pub amount: u64,
    #[serde(with = "hex32")]
    pub lock_hash: Hash32,
    #[serde(with = "hex32")]
    pub secret: Hash32,
    pub hd_counter: u32,
}

/// Persisted record for a joined federation, its `N` guardian failover URLs, soft cap, and
/// cached 1,024-leaf privacy Merkle subtrees.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationRecord {
    pub info: FederationInfo,
    pub guardian_urls: Vec<String>,
    pub soft_balance_cap_grains: u64,
    /// Keyed by `"{tree_id}:{bucket_index}"` -> cached 1,024-leaf subtree bucket.
    #[serde(default)]
    pub cached_subtrees: BTreeMap<String, MerkleSubtreeResponse>,
    /// Highest ML-DSA-65 quorum-attested `epoch_id` observed for this federation (anti-stale-root replay).
    #[serde(default)]
    pub last_attested_epoch_id: u64,
    /// Highest ML-DSA-65 quorum-attested `epoch_timestamp` observed for this federation (monotonic).
    #[serde(default)]
    pub last_attested_epoch_timestamp: u64,
}

impl FederationRecord {
    pub fn subtree_key(tree_id: u32, bucket_index: u32) -> String {
        format!("{tree_id}:{bucket_index}")
    }
}

/// Persisted record for a pending L1 deposit mint quote.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingMintQuoteRecord {
    #[serde(with = "hex32")]
    pub fed_id: Hash32,
    pub quote: MintQuote,
    /// Allocated `(tree_id, hd_counter)` for idempotent retry of `POST /v1/mint/xsl`.
    #[serde(default)]
    pub allocated_counter: Option<(u32, u32)>,
    /// Deterministic HD index passed to `derive_mint_claim_keypair(master_seed, fed_id, idx)`
    /// for signing `POST /v1/mint/xsl` (and any supplemental quotes on the same deposit address).
    #[serde(default)]
    pub claim_key_index: Option<u32>,
}

/// Write-ahead persisted record for an in-flight `send` swap, written & `fsync`ed BEFORE proving
/// or calling `POST /v1/swap` so lost HTTP responses never orphan recipient bearer notes or change.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingSendRecord {
    pub request_id: String,
    #[serde(with = "hex32")]
    pub fed_id: Hash32,
    pub suite_id: u8,
    pub gateway_url: String,
    pub in_tree_id: u32,
    pub out_tree_id: u32,
    pub input_note_ids: Vec<String>,
    #[serde(with = "hex32_vec")]
    pub input_nullifiers: Vec<Hash32>,
    pub change_counter: Option<u32>,
    pub change_amount: u64,
    #[serde(with = "hex32")]
    pub recipient_secret: Hash32,
    pub recipient_amount: u64,
    #[serde(default, with = "opt_hex_bytes")]
    pub recipient_lock_desc: Option<Vec<u8>>,
    #[serde(with = "hex32_vec")]
    pub out_commitments: Vec<Hash32>,
    #[serde(with = "hex32")]
    pub bind_digest: Hash32,
    #[serde(default)]
    pub recovery_hints: Vec<RecoveryHintEnvelope>,
    pub fee_grains: u64,
    pub memo: String,
    /// Allocated monotonic `send_counters` index for `recipient_secret` when deterministically
    /// derived via `derive_send_note_secret` (`None` when a caller-provided `secret_override` was used).
    #[serde(default)]
    pub recipient_send_counter: Option<u32>,
}

/// Lifecycle state of an outgoing sent eCash token tracked in the wallet's encrypted outbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SentTokenState {
    Unclaimed,
    ClaimedByRecipient,
    ReclaimedBySelf,
}

impl SentTokenState {
    /// Return `true` when this sent token has reached a final state (`ClaimedByRecipient` or
    /// `ReclaimedBySelf`) and can safely be dismissed from local history.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::ClaimedByRecipient | Self::ReclaimedBySelf)
    }
}

/// Persisted record of an outgoing sent eCash token stored in the encrypted wallet outbox
/// so users can reopen, re-share, check claim status, or reclaim unclaimed bearer tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentTokenRecord {
    pub id: String,
    #[serde(with = "hex32")]
    pub fed_id: Hash32,
    pub tree_id: u32,
    pub leaf_index: u32,
    pub amount_grains: u64,
    pub fee_grains: u64,
    pub memo: String,
    pub token: String,
    #[serde(with = "hex32")]
    pub nullifier: Hash32,
    pub created_unix: u64,
    pub state: SentTokenState,
    #[serde(default)]
    pub send_counter: Option<u32>,
    #[serde(default)]
    pub has_lock_descriptor: bool,
}

/// Mode under which a persisted `PendingReceiveRecord` should be resumed by `recover_pending()`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PendingReceiveMode {
    #[default]
    Plain,
    HtlcClaim {
        #[serde(with = "hex32")]
        preimage: Hash32,
    },
    Refund,
}

/// Persisted idempotency record for an in-flight `receive` swap-on-receipt, ensuring retries
/// after a dropped HTTP response reuse the exact same `(out_tree_id, hd_counter, request_id,
/// fee_grains, out_amount, out_commitments, bind_digest, recovery_hints, mode)` (#5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingReceiveRecord {
    pub out_tree_id: u32,
    pub hd_counter: u32,
    pub request_id: String,
    /// Original `scashA...` token string so `recover_pending()` can resume an interrupted receive.
    #[serde(default)]
    pub token_str: String,
    #[serde(default)]
    pub fee_grains: u64,
    #[serde(default)]
    pub out_amount: u64,
    #[serde(default, with = "hex32_vec")]
    pub out_commitments: Vec<Hash32>,
    #[serde(default, with = "opt_hex32")]
    pub bind_digest: Option<Hash32>,
    #[serde(default)]
    pub recovery_hints: Vec<RecoveryHintEnvelope>,
    #[serde(default)]
    pub mode: PendingReceiveMode,
}

/// Write-ahead persisted record for an in-flight confirmation-atomic L1 melt, written & `fsync`ed
/// BEFORE proving or calling `POST /v1/melt/xsl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingMeltRecord {
    pub quote_id: String,
    pub request_id: String,
    #[serde(with = "hex32")]
    pub fed_id: Hash32,
    pub in_tree_id: u32,
    pub out_tree_id: u32,
    pub target_address: String,
    pub amount_grains: u64,
    pub fee_reserve_grains: u64,
    pub input_note_ids: Vec<String>,
    #[serde(default, with = "hex32_vec")]
    pub input_nullifiers: Vec<Hash32>,
    pub pending_change_notes: Vec<PendingOutputNote>,
    pub pending_refund_note: Option<PendingOutputNote>,
    #[serde(default, with = "opt_hex32")]
    pub refund_note_id: Option<Hash32>,
    #[serde(default, with = "opt_hex32")]
    pub refund_lock_hash: Option<Hash32>,
    #[serde(default)]
    pub refund_recovery_hint: Option<RecoveryHintEnvelope>,
    #[serde(default, with = "hex32_vec")]
    pub out_commitments: Vec<Hash32>,
    #[serde(default, with = "hex32")]
    pub bind_digest: Hash32,
    #[serde(default)]
    pub recovery_hints: Vec<RecoveryHintEnvelope>,
    /// `false` until `POST /v1/melt/xsl` returns a response (allows `recover_pending` to retry!).
    #[serde(default = "default_true")]
    pub submitted: bool,
    pub state: MeltState,
    #[serde(default, with = "opt_hex32")]
    pub l1_txid: Option<Hash32>,
}

fn default_true() -> bool {
    true
}

fn is_true(v: &bool) -> bool {
    *v
}

fn default_next_subseed_index() -> u32 {
    1
}

fn is_default_next_subseed_index(idx: &u32) -> bool {
    *idx == 1
}

/// Zeroizing lowercase-hex serde codec for an optional 64-byte SIP-0003 sub-seed.
/// Errors never quote the input string because it is secret key material.
mod opt_zeroizing_hex64 {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    use scruple_cash_core::SUBSEED_LEN;

    pub fn serialize<S: Serializer>(
        seed: &Option<Zeroizing<[u8; SUBSEED_LEN]>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match seed {
            Some(bytes) => {
                let mut buf = Zeroizing::new([0u8; SUBSEED_LEN * 2]);
                hex::encode_to_slice(bytes.as_ref(), buf.as_mut())
                    .expect("stack hex buffer length matches 2 * SUBSEED_LEN");
                let s = std::str::from_utf8(buf.as_ref()).expect("hex encoding is valid ASCII");
                serializer.serialize_some(s)
            }
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Zeroizing<[u8; SUBSEED_LEN]>>, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?.map(Zeroizing::new);
        match opt {
            None => Ok(None),
            Some(hex_str) => {
                let mut out = Zeroizing::new([0u8; SUBSEED_LEN]);
                hex::decode_to_slice(hex_str.trim(), out.as_mut()).map_err(|_| {
                    serde::de::Error::custom("expected 64-byte (128-hex) SIP-0003 sub-seed")
                })?;
                Ok(Some(out))
            }
        }
    }
}

/// Serde helper for `BTreeMap<u32, V>` that uses stringified decimal keys so deserialization works
/// identically under both encrypted `serde_json::from_slice` AND plaintext `DiskEnvelope::Plain`
/// (which buffers through serde's internally-tagged `Content` deserializer).
mod u32_key_map {
    use std::collections::BTreeMap;

    use serde::ser::SerializeMap;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer, V: Serialize>(
        map: &BTreeMap<u32, V>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_map(Some(map.len()))?;
        for (k, v) in map {
            s.serialize_entry(&k.to_string(), v)?;
        }
        s.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>, V: Deserialize<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<u32, V>, D::Error> {
        let raw = BTreeMap::<String, V>::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for (k, v) in raw {
            let idx = k.parse::<u32>().map_err(|_| {
                serde::de::Error::custom(format!("expected u32 map key, got {k:?}"))
            })?;
            if out.insert(idx, v).is_some() {
                return Err(serde::de::Error::custom(format!(
                    "duplicate u32 map key {idx}"
                )));
            }
        }
        Ok(out)
    }
}

/// Lifecycle status of a provisioned SIP-0003 sub-seed slot tracked by a primary wallet (§3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SubSeedSlotStatus {
    Active,
    Retired,
    Compromised,
}

impl SubSeedSlotStatus {
    /// Return `true` if transitioning from `self` to `target` is permitted under SIP-0003 §3.5.
    ///
    /// Transitions are strictly monotonic:
    /// - `Active -> Active | Retired | Compromised`
    /// - `Retired -> Retired | Compromised`
    /// - `Compromised -> Compromised` (permanent; never reactivated or downgraded)
    pub fn can_transition_to(self, target: Self) -> bool {
        matches!(
            (self, target),
            (Self::Active, _)
                | (Self::Retired, Self::Retired | Self::Compromised)
                | (Self::Compromised, Self::Compromised)
        )
    }
}

/// Non-secret metadata recorded on a primary wallet for a provisioned SIP-0003 sub-wallet slot.
/// Never stores derived sub-seed bytes; the primary wallet can re-derive any slot deterministically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionedSubSeedRecord {
    pub subseed_index: u32,
    #[serde(default)]
    pub label: String,
    pub created_unix: u64,
    pub status: SubSeedSlotStatus,
}

/// Persisted HTLC preimage secret created by this wallet when generating an HTLC invoice.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HtlcSecretRecord {
    #[serde(with = "hex32")]
    pub htlc_digest: Hash32,
    #[serde(with = "hex32")]
    pub preimage: Hash32,
    pub amount_grains: u64,
    /// Optional lowercase-hex federation ID binding this HTLC invoice to a specific federation.
    #[serde(default)]
    pub fed_id: Option<String>,
}

/// Lightweight pointer to a previously issued primary mint quote kept until `monitor_until_unix`
/// so `recover_pending()` can automatically discover and mint top-up or auto-split supplemental
/// quotes surfaced in `additional_quote_ids`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedMintQuoteRef {
    #[serde(with = "hex32")]
    pub fed_id: Hash32,
    pub monitor_until_unix: u64,
    /// Preserved HD claim key index so future supplemental quotes (`_ext_...`) on this address
    /// can be signed in O(1).
    #[serde(default)]
    pub claim_key_index: Option<u32>,
}

/// Cached result of a completed plain bearer token receive keyed by
/// `(fed_id, in_tree_id, input_nullifiers_hash)` so replaying an already-received bearer token to
/// the same wallet returns idempotent success without burning an HD counter, proving a STARK, or
/// hitting a 409 conflict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletedReceiveRecord {
    pub note_id: String,
    pub swap_response: SwapResponse,
    #[serde(default)]
    pub recorded_seq: u64,
}

/// Complete serializable multi-federation wallet database.
///
/// Supports either a primary 24-word BIP-39 mnemonic wallet (`mnemonic` non-empty, `subseed_index`
/// and `sub_seed` `None`) OR a SIP-0003 isolated sub-seed wallet (`mnemonic` empty, `subseed_index`
/// `Some(k >= 1)`, `sub_seed` `Some(sub_seed_64)`). Master mnemonics are NEVER stored in sub-seed
/// wallets, and both `mnemonic` and `sub_seed` are redacted in `Debug` output.
#[derive(Clone, Serialize, Deserialize)]
pub struct WalletData {
    pub version: u8,
    pub network: Network,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mnemonic: String,
    /// SIP-0003 slot index (`>= 1`) when this wallet is backed by a sub-seed instead of a mnemonic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subseed_index: Option<u32>,
    /// 64-byte SIP-0003 sub-seed (128 lowercase hex chars on disk) when backed by a sub-seed.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_zeroizing_hex64"
    )]
    pub sub_seed: Option<Zeroizing<[u8; SUBSEED_LEN]>>,
    /// Next sequential SIP-0003 slot index to allocate when provisioning from a primary wallet.
    #[serde(
        default = "default_next_subseed_index",
        skip_serializing_if = "is_default_next_subseed_index"
    )]
    pub next_subseed_index: u32,
    /// Whether sequential SIP-0003 slot allocation (`provision_next_sub_seed`) is confirmed safe
    /// for this primary wallet. Defaults to `true` for freshly generated wallets (`Wallet::init`)
    /// and legacy pre-SIP-0003 `wallet.json` files; initialized to `false` when a primary wallet
    /// is imported or restored from an existing 24-word mnemonic (`Wallet::from_mnemonic` /
    /// `Wallet::restore_from_mnemonic`) until `Wallet::confirm_next_subseed_index` is called.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub subseed_allocation_confirmed: bool,
    /// Non-secret metadata for SIP-0003 child slots provisioned from this primary wallet.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "u32_key_map"
    )]
    pub provisioned_subseeds: BTreeMap<u32, ProvisionedSubSeedRecord>,
    pub default_soft_balance_cap_grains: u64,
    /// Monotonic HD derivation counters per `(federation_id, tree_id)`. NEVER resets backward!
    pub counters: MonotonicCounterTracker,
    /// Monotonic HD derivation counters per `(federation_id, tree_id)` for outgoing sent-note
    /// secrets (`scruple-ecash-send-secret-v1`). NEVER resets backward!
    #[serde(default)]
    pub send_counters: MonotonicCounterTracker,
    /// Joined federations keyed by lowercase hex `federation_id`.
    pub federations: BTreeMap<String, FederationRecord>,
    /// All tracked notes across all joined federations.
    pub notes: Vec<WalletNote>,
    /// Persisted outgoing sent eCash tokens keyed by `SentTokenRecord::id` (`request_id`).
    #[serde(default)]
    pub sent_tokens: BTreeMap<String, SentTokenRecord>,
    /// Active / recent L1 deposit mint quotes keyed by `quote_id`.
    #[serde(default)]
    pub pending_mint_quotes: BTreeMap<String, PendingMintQuoteRecord>,
    /// Recently issued primary mint quotes monitored for `additional_quote_ids` top-ups/splits.
    #[serde(default)]
    pub recent_issued_mint_quotes: BTreeMap<String, IssuedMintQuoteRef>,
    /// In-flight write-ahead sends keyed by `request_id`.
    #[serde(default)]
    pub pending_sends: BTreeMap<String, PendingSendRecord>,
    /// Active / recent L1 melts keyed by `quote_id`.
    #[serde(default)]
    pub pending_melts: BTreeMap<String, PendingMeltRecord>,
    /// In-flight swap-on-receipt records keyed by `"{fed_id_hex}:{in_tree_id}:{nf0_hex}"`.
    #[serde(default)]
    pub pending_receives: BTreeMap<String, PendingReceiveRecord>,
    /// Completed token receives keyed by `"{fed_id_hex}:{in_tree_id}:{all_nfs_hash_hex}"`.
    #[serde(default)]
    pub completed_receives: BTreeMap<String, CompletedReceiveRecord>,
    /// Locally generated HTLC preimages keyed by lowercase hex `htlc_digest`.
    #[serde(default)]
    pub htlc_secrets: BTreeMap<String, HtlcSecretRecord>,
    /// Monotonic per-federation counter for per-quote SQIsign mint claim key derivation.
    #[serde(default)]
    pub mint_claim_counters: BTreeMap<String, u32>,
    /// Reserved SIP-0002 prepared receive counters per `"{fed_id_hex}:{tree_id}"` (Issue #24).
    /// Stores ONLY counter indices (never raw secrets) so repeated `prepare_receive_secrets()`
    /// calls refill unused slots without blindly advancing `counters` and creating restore gaps.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reserved_receive_counters: BTreeMap<String, Vec<u32>>,
    #[serde(default)]
    pub next_local_seq: u64,
}

impl fmt::Debug for WalletData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletData")
            .field("version", &self.version)
            .field("network", &self.network)
            .field(
                "mnemonic",
                if self.mnemonic.is_empty() {
                    &""
                } else {
                    &"<redacted>"
                },
            )
            .field("subseed_index", &self.subseed_index)
            .field("sub_seed", &self.sub_seed.as_ref().map(|_| "<redacted>"))
            .field("next_subseed_index", &self.next_subseed_index)
            .field(
                "subseed_allocation_confirmed",
                &self.subseed_allocation_confirmed,
            )
            .field("provisioned_subseeds", &self.provisioned_subseeds)
            .field(
                "default_soft_balance_cap_grains",
                &self.default_soft_balance_cap_grains,
            )
            .field("counters", &self.counters)
            .field("send_counters", &self.send_counters)
            .field("federations_count", &self.federations.len())
            .field("notes_count", &self.notes.len())
            .field("sent_tokens_count", &self.sent_tokens.len())
            .field("next_local_seq", &self.next_local_seq)
            .finish()
    }
}

impl WalletData {
    pub fn new(network: Network, mnemonic: String, default_soft_balance_cap_grains: u64) -> Self {
        Self {
            version: 1,
            network,
            mnemonic,
            subseed_index: None,
            sub_seed: None,
            next_subseed_index: 1,
            subseed_allocation_confirmed: true,
            provisioned_subseeds: BTreeMap::new(),
            default_soft_balance_cap_grains,
            counters: MonotonicCounterTracker::new(),
            send_counters: MonotonicCounterTracker::new(),
            federations: BTreeMap::new(),
            notes: Vec::new(),
            sent_tokens: BTreeMap::new(),
            pending_mint_quotes: BTreeMap::new(),
            recent_issued_mint_quotes: BTreeMap::new(),
            pending_sends: BTreeMap::new(),
            pending_melts: BTreeMap::new(),
            pending_receives: BTreeMap::new(),
            completed_receives: BTreeMap::new(),
            htlc_secrets: BTreeMap::new(),
            mint_claim_counters: BTreeMap::new(),
            reserved_receive_counters: BTreeMap::new(),
            next_local_seq: 1,
        }
    }

    /// Construct a SIP-0003 sub-seed-backed wallet database without any master mnemonic.
    pub fn new_sub_seed(
        network: Network,
        subseed_index: u32,
        sub_seed: [u8; SUBSEED_LEN],
        default_soft_balance_cap_grains: u64,
    ) -> Self {
        Self {
            version: 1,
            network,
            mnemonic: String::new(),
            subseed_index: Some(subseed_index),
            sub_seed: Some(Zeroizing::new(sub_seed)),
            next_subseed_index: 1,
            subseed_allocation_confirmed: true,
            provisioned_subseeds: BTreeMap::new(),
            default_soft_balance_cap_grains,
            counters: MonotonicCounterTracker::new(),
            send_counters: MonotonicCounterTracker::new(),
            federations: BTreeMap::new(),
            notes: Vec::new(),
            sent_tokens: BTreeMap::new(),
            pending_mint_quotes: BTreeMap::new(),
            recent_issued_mint_quotes: BTreeMap::new(),
            pending_sends: BTreeMap::new(),
            pending_melts: BTreeMap::new(),
            pending_receives: BTreeMap::new(),
            completed_receives: BTreeMap::new(),
            htlc_secrets: BTreeMap::new(),
            mint_claim_counters: BTreeMap::new(),
            reserved_receive_counters: BTreeMap::new(),
            next_local_seq: 1,
        }
    }

    /// Canonical key in [`Self::reserved_receive_counters`] for `(fed_id, tree_id)`.
    pub fn reserved_receive_key(fed_id: &Hash32, tree_id: u32) -> String {
        format!("{}:{tree_id}", hex::encode(fed_id))
    }

    /// Return `true` if this wallet is backed by a SIP-0003 sub-seed rather than a master mnemonic.
    pub fn is_sub_seed(&self) -> bool {
        self.subseed_index.is_some() || self.sub_seed.is_some()
    }

    /// Validate wallet key material invariants and resolve the active 64-byte root seed
    /// (`master_seed_64` for primary mnemonic wallets, or `sub_seed_64` for SIP-0003 sub-seed
    /// wallets). Rejects wallets having neither, both, partial sub-seed fields, index `0`, or an
    /// all-zero sub-seed.
    pub fn resolve_root_seed(&self) -> WalletResult<Zeroizing<[u8; SUBSEED_LEN]>> {
        let has_mnemonic = !self.mnemonic.trim().is_empty();
        match (has_mnemonic, self.subseed_index, &self.sub_seed) {
            (true, None, None) => {
                let mnemonic = parse_mnemonic_24(&self.mnemonic)?;
                Ok(mnemonic_to_master_seed(&mnemonic, ""))
            }
            (false, Some(index), Some(seed)) => {
                if index == 0 {
                    return Err(WalletError::Core(CoreError::InvalidSubSeedIndex(0)));
                }
                if **seed == [0u8; SUBSEED_LEN] {
                    return Err(WalletError::Core(CoreError::InvalidSubSeedToken(
                        "sub-seed is all zero",
                    )));
                }
                Ok(seed.clone())
            }
            (true, _, _) => Err(WalletError::Storage(
                "corrupt wallet: contains both a mnemonic and sub-seed material".into(),
            )),
            (false, None, None) => Err(WalletError::Storage(
                "corrupt wallet: missing both mnemonic and sub-seed".into(),
            )),
            (false, Some(_), None) | (false, None, Some(_)) => Err(WalletError::Storage(
                "corrupt sub-seed wallet: missing subseed_index or sub_seed".into(),
            )),
        }
    }

    pub fn allocate_local_id(&mut self, prefix: &str) -> String {
        let seq = self.next_local_seq;
        self.next_local_seq = self.next_local_seq.saturating_add(1);
        format!("{prefix}_{seq:08x}")
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case")]
enum DiskEnvelope<T> {
    Plain {
        data: Box<T>,
    },
    /// Legacy pre-Argon2id BLAKE3-KDF envelope (read-only backward compatibility).
    EncryptedChaCha20Poly1305 {
        salt_hex: String,
        nonce_hex: String,
        ciphertext_hex: String,
    },
    /// Hardened Argon2id + ChaCha20-Poly1305 encrypted wallet envelope.
    EncryptedArgon2idChaCha20Poly1305 {
        salt_hex: String,
        nonce_hex: String,
        ciphertext_hex: String,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    },
}

#[derive(Serialize)]
#[serde(tag = "format", rename_all = "snake_case")]
enum DiskEnvelopeRef<'a, T> {
    Plain {
        data: &'a T,
    },
    EncryptedArgon2idChaCha20Poly1305 {
        salt_hex: String,
        nonce_hex: String,
        ciphertext_hex: String,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    },
}

fn derive_wallet_enc_key_argon2id(
    passphrase: &str,
    salt: &[u8; 16],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> WalletResult<Zeroizing<[u8; 32]>> {
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| WalletError::Crypto(format!("invalid Argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|e| WalletError::Crypto(format!("Argon2id KDF failed: {e}")))?;
    Ok(key)
}

fn derive_wallet_enc_key_legacy(passphrase: &str, salt: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"scruple-wallet-enc-v1");
    hasher.update(salt);
    hasher.update(passphrase.as_bytes());
    let mut key = Zeroizing::new(*hasher.finalize().as_bytes());
    for _ in 0..LEGACY_WALLET_KDF_ROUNDS {
        let mut h = blake3::Hasher::new();
        h.update(b"scruple-wallet-kdf-v1");
        h.update(key.as_ref());
        h.update(salt);
        *key = *h.finalize().as_bytes();
    }
    key
}

/// Maximum number of encrypted saves per cached Argon2id salt before rotating to a fresh salt
/// and derived key (defense-in-depth well below ChaCha20-Poly1305's 96-bit random nonce birthday
/// bound). Concurrent processes should serialize access with [`WalletStore::lock_wallet_dir`].
const MAX_SAVES_PER_CACHED_SALT: u32 = 1_024;
const MAX_NONCE_DRAW_ATTEMPTS: usize = 8;

#[derive(Clone)]
struct CachedArgon2Key {
    salt: [u8; 16],
    key: Zeroizing<[u8; 32]>,
    last_nonce: Option<[u8; 12]>,
    saves_with_salt: u32,
}

/// On-disk wallet persistence manager with `fsync`-hardened atomic writes and optional Argon2id +
/// ChaCha20-Poly1305 passphrase encryption.
#[derive(Clone)]
pub struct WalletStore {
    path: PathBuf,
    passphrase: Option<Zeroizing<String>>,
    /// Cache for the Argon2id key derived under the current `(ARGON2_M_COST_KIB, ARGON2_T_COST,
    /// ARGON2_P_COST)` parameters so repeated `save()` calls reuse the derived key up to
    /// `MAX_SAVES_PER_CACHED_SALT` writes while always drawing a fresh CSPRNG 12-byte
    /// ChaCha20-Poly1305 nonce on every write (and rotating salt automatically on threshold).
    cached_key: Arc<Mutex<Option<CachedArgon2Key>>>,
}

impl fmt::Debug for WalletStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletStore")
            .field("path", &self.path)
            .field("encrypted", &self.passphrase.is_some())
            .finish()
    }
}

/// Wallet folders this process has open, so a second open in the same process is refused even
/// where the system can't lock files.
static OPEN_WALLET_DIRS: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

fn open_wallet_dirs() -> std::sync::MutexGuard<'static, HashSet<PathBuf>> {
    OPEN_WALLET_DIRS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Keeps a wallet folder to one user at a time while it is held.
///
/// Each open wallet keeps all of its state in memory and saves all of it on every change, so two
/// copies would save over each other. The lock combines `<wallet_dir>/wallet.lock`, which keeps
/// out other processes, with a list of the folders this process has open, which keeps out a
/// second copy in this process even where the system can't lock files.
pub struct WalletDirLock {
    dir: PathBuf,
    // Dropping the file releases the OS lock, after `Drop` has left the process list.
    file: Option<File>,
    created_dir: bool,
    created_file: bool,
}

impl fmt::Debug for WalletDirLock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletDirLock")
            .field("dir", &self.dir)
            .field("locks_other_processes", &self.file.is_some())
            .finish()
    }
}

impl WalletDirLock {
    fn acquire(dir: &Path, create: bool, wait: bool) -> WalletResult<Self> {
        let storage = |what: &str, e: std::io::Error| {
            WalletError::Storage(format!("{what} {}: {e}", dir.display()))
        };
        let created_dir = match fs::symlink_metadata(dir) {
            Ok(_) => false,
            Err(e) if e.kind() == ErrorKind::NotFound && !create => {
                return Err(WalletError::Storage(format!(
                    "no wallet at {}",
                    dir.display()
                )));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                create_private_dir(dir).map_err(|e| storage("failed to create wallet folder", e))?
            }
            Err(e) => return Err(storage("failed to open wallet folder", e)),
        };
        let canonical = match fs::canonicalize(dir) {
            Ok(path) => path,
            Err(e) => {
                if created_dir {
                    let _ = fs::remove_dir(dir);
                }
                return Err(storage("failed to open wallet folder", e));
            }
        };
        if !open_wallet_dirs().insert(canonical.clone()) {
            return Err(WalletError::WalletInUse(dir.display().to_string()));
        }
        // From here on, dropping `lock` leaves the process list.
        let mut lock = Self {
            dir: canonical,
            file: None,
            created_dir,
            created_file: false,
        };
        match lock.lock_file(wait) {
            Ok(()) => Ok(lock),
            Err(e) => {
                let in_use = matches!(e, WalletError::WalletInUse(_));
                if !in_use {
                    lock.discard_if_unused();
                }
                Err(match e {
                    WalletError::WalletInUse(_) => {
                        WalletError::WalletInUse(dir.display().to_string())
                    }
                    other => other,
                })
            }
        }
    }

    fn lock_file(&mut self, wait: bool) -> WalletResult<()> {
        let path = self.dir.join(WALLET_LOCK_FILE);
        let err = |e: std::io::Error| {
            WalletError::Storage(format!(
                "failed to lock wallet file {}: {e}",
                path.display()
            ))
        };
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(WalletError::Storage(format!(
                "refusing to use {}: it is a symlink",
                path.display()
            )));
        }
        let file = match lock_file_options(true).open(&path) {
            Ok(file) => {
                self.created_file = true;
                file
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                lock_file_options(false).open(&path).map_err(err)?
            }
            Err(e) => return Err(err(e)),
        };
        let locked = if wait {
            file.lock().map_err(TryLockError::Error)
        } else {
            file.try_lock()
        };
        match locked {
            Ok(()) => self.file = Some(file),
            Err(TryLockError::WouldBlock) => {
                return Err(WalletError::WalletInUse(self.dir.display().to_string()));
            }
            // Without OS locks, the process list still keeps out a second copy in this process.
            // Waiting callers want other processes kept out too, so they fail instead.
            Err(TryLockError::Error(e)) if e.kind() == ErrorKind::Unsupported && !wait => {}
            Err(TryLockError::Error(e)) => return Err(err(e)),
        }
        Ok(())
    }

    /// Whether other processes are kept out as well as this one. False where the system can't
    /// lock files.
    pub fn locks_other_processes(&self) -> bool {
        self.file.is_some()
    }

    /// Release the lock after creating, importing or restoring a wallet failed, and remove what
    /// taking it created, the lock file and an empty new folder, unless a wallet was saved there.
    pub fn discard_if_unused(self) {
        self.discard_if_unused_for(WALLET_STATE_FILE);
    }

    /// Release the lock and remove what taking it created unless `state_file` exists in the folder.
    pub(crate) fn discard_if_unused_for(self, state_file: &str) {
        let state_saved = fs::symlink_metadata(self.dir.join(state_file)).is_ok();
        if !state_saved {
            if self.created_file {
                let _ = fs::remove_file(self.dir.join(WALLET_LOCK_FILE));
            }
            if self.created_dir {
                // Fails, as it should, if anything else is in the folder.
                let _ = fs::remove_dir(&self.dir);
            }
        }
    }
}

impl Drop for WalletDirLock {
    fn drop(&mut self) {
        open_wallet_dirs().remove(&self.dir);
    }
}

/// Create `dir` readable only by its owner, with any missing parents. Returns whether `dir`
/// itself was created here rather than by someone else at the same moment.
fn create_private_dir(dir: &Path) -> std::io::Result<bool> {
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(dir) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

/// Options for opening the lock file: owner-only, and never through a symlink, so another user
/// can't hold the lock on it or point it somewhere else.
fn lock_file_options(create_new: bool) -> OpenOptions {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(create_new);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts
}

impl WalletStore {
    pub fn new(wallet_dir: impl AsRef<Path>, passphrase: Option<String>) -> Self {
        Self::with_file_name(wallet_dir, WALLET_STATE_FILE, passphrase)
    }

    pub(crate) fn with_file_name(
        dir: impl AsRef<Path>,
        file_name: &str,
        passphrase: Option<String>,
    ) -> Self {
        Self {
            path: dir.as_ref().join(file_name),
            passphrase: passphrase.filter(|p| !p.is_empty()).map(Zeroizing::new),
            cached_key: Arc::new(Mutex::new(None)),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn exists(&self) -> bool {
        self.path.is_file()
    }

    /// Lock `wallet_dir` for this process, waiting for as long as another process holds it (#5).
    ///
    /// Creates the folder if needed. Fails where the system can't lock files, because then other
    /// processes couldn't be kept out.
    pub fn lock_wallet_dir(wallet_dir: impl AsRef<Path>) -> WalletResult<WalletDirLock> {
        WalletDirLock::acquire(wallet_dir.as_ref(), true, true)
    }

    /// Like [`WalletStore::lock_wallet_dir`], but fails with [`WalletError::WalletInUse`] instead
    /// of waiting, and never fails just because the system can't lock files: the lock then keeps
    /// out only other users in this process (see [`WalletDirLock::locks_other_processes`]).
    ///
    /// With `create` false, a missing folder is an error rather than created.
    pub fn try_lock_wallet_dir(
        wallet_dir: impl AsRef<Path>,
        create: bool,
    ) -> WalletResult<WalletDirLock> {
        WalletDirLock::acquire(wallet_dir.as_ref(), create, false)
    }

    pub fn save(&self, data: &WalletData) -> WalletResult<()> {
        self.save_json(data)
    }

    pub(crate) fn save_json<T: Serialize>(&self, data: &T) -> WalletResult<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| WalletError::Storage(e.to_string()))?;
        }

        let envelope = match &self.passphrase {
            Some(pass) => {
                let plaintext = Zeroizing::new(
                    serde_json::to_vec(data)
                        .map_err(|e| WalletError::Storage(format!("serialize wallet: {e}")))?,
                );
                let (salt, nonce, ciphertext) =
                    self.encrypt_wallet_plaintext(pass.as_str(), plaintext.as_slice())?;
                DiskEnvelopeRef::EncryptedArgon2idChaCha20Poly1305 {
                    salt_hex: hex::encode(salt),
                    nonce_hex: hex::encode(nonce),
                    ciphertext_hex: hex::encode(ciphertext),
                    m_cost_kib: ARGON2_M_COST_KIB,
                    t_cost: ARGON2_T_COST,
                    p_cost: ARGON2_P_COST,
                }
            }
            None => DiskEnvelopeRef::Plain { data },
        };

        let bytes = Zeroizing::new(
            serde_json::to_vec_pretty(&envelope)
                .map_err(|e| WalletError::Storage(format!("encode wallet file: {e}")))?,
        );

        // Unique per-process/per-save temp file so concurrent saves never truncate each other (#5).
        let rand_suffix = OsRng.next_u64();
        let pid = std::process::id();
        let base_name = self
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(WALLET_STATE_FILE);
        let tmp = self
            .path
            .with_file_name(format!(".{base_name}.{pid}.{rand_suffix:016x}.tmp"));
        {
            let mut opts = OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts
                .open(&tmp)
                .map_err(|e| WalletError::Storage(e.to_string()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let perms = fs::Permissions::from_mode(0o600);
                file.set_permissions(perms)
                    .map_err(|e| WalletError::Storage(e.to_string()))?;
            }
            file.write_all(bytes.as_slice())
                .map_err(|e| WalletError::Storage(e.to_string()))?;
            file.sync_all()
                .map_err(|e| WalletError::Storage(format!("fsync wallet tmp file: {e}")))?;
        }
        fs::rename(&tmp, &self.path).map_err(|e| WalletError::Storage(e.to_string()))?;
        #[cfg(unix)]
        if let Some(parent) = self.path.parent() {
            if let Ok(dir_fd) = File::open(parent) {
                let _ = dir_fd.sync_all();
            }
        }
        Ok(())
    }

    pub fn load(&self) -> WalletResult<WalletData> {
        self.load_json()
    }

    pub(crate) fn load_json<T: DeserializeOwned>(&self) -> WalletResult<T> {
        let bytes = Zeroizing::new(fs::read(&self.path).map_err(|e| {
            WalletError::Storage(format!(
                "failed to open wallet at {}: {e}",
                self.path.display()
            ))
        })?);
        let envelope: DiskEnvelope<T> = serde_json::from_slice(bytes.as_slice())
            .map_err(|e| WalletError::Storage(format!("corrupt wallet file: {e}")))?;

        let (salt_hex, nonce_hex, ciphertext_hex, argon2_params) = match envelope {
            DiskEnvelope::Plain { data } => {
                if let Ok(mut guard) = self.cached_key.lock() {
                    *guard = None;
                }
                return Ok(*data);
            }
            DiskEnvelope::EncryptedArgon2idChaCha20Poly1305 {
                salt_hex,
                nonce_hex,
                ciphertext_hex,
                m_cost_kib,
                t_cost,
                p_cost,
            } => (
                salt_hex,
                nonce_hex,
                ciphertext_hex,
                Some((m_cost_kib, t_cost, p_cost)),
            ),
            DiskEnvelope::EncryptedChaCha20Poly1305 {
                salt_hex,
                nonce_hex,
                ciphertext_hex,
            } => (salt_hex, nonce_hex, ciphertext_hex, None),
        };
        let pass = self.passphrase.as_ref().ok_or_else(|| {
            WalletError::Crypto("wallet is encrypted; provide --passphrase".into())
        })?;
        let (salt, nonce, ct) = decode_encrypted_fields(&salt_hex, &nonce_hex, &ciphertext_hex)?;
        let current_argon2 =
            argon2_params == Some((ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST));
        let cached_hit = if current_argon2 {
            self.cached_key
                .lock()
                .ok()
                .and_then(|g| g.as_ref().filter(|c| c.salt == salt).map(|c| c.key.clone()))
        } else {
            None
        };
        let key = match (cached_hit, argon2_params) {
            (Some(k), _) => k,
            (None, Some((m_cost_kib, t_cost, p_cost))) => {
                derive_wallet_enc_key_argon2id(pass.as_str(), &salt, m_cost_kib, t_cost, p_cost)?
            }
            (None, None) => derive_wallet_enc_key_legacy(pass.as_str(), &salt),
        };
        let data = decrypt_json_value(&key, &nonce, &ct)?;
        if let Ok(mut guard) = self.cached_key.lock() {
            if current_argon2 {
                let prev_saves = guard
                    .as_ref()
                    .filter(|c| c.salt == salt)
                    .map_or(0, |c| c.saves_with_salt);
                *guard = Some(CachedArgon2Key {
                    salt,
                    key,
                    last_nonce: Some(nonce),
                    saves_with_salt: prev_saves,
                });
            } else {
                *guard = None;
            }
        }
        Ok(data)
    }

    fn encrypt_wallet_plaintext(
        &self,
        passphrase: &str,
        plaintext: &[u8],
    ) -> WalletResult<([u8; 16], [u8; 12], Vec<u8>)> {
        if let Ok(mut guard) = self.cached_key.lock() {
            if let Some(cached) = guard.as_mut() {
                if cached.saves_with_salt < MAX_SAVES_PER_CACHED_SALT {
                    let nonce = draw_fresh_nonce(cached.last_nonce)?;
                    cached.last_nonce = Some(nonce);
                    cached.saves_with_salt += 1;
                    let cipher = ChaCha20Poly1305::new(Key::from_slice(cached.key.as_ref()));
                    let ciphertext = cipher
                        .encrypt(Nonce::from_slice(&nonce), plaintext)
                        .map_err(|_| WalletError::Crypto("wallet AEAD encryption failed".into()))?;
                    return Ok((cached.salt, nonce, ciphertext));
                }
            }
        }

        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let key = derive_wallet_enc_key_argon2id(
            passphrase,
            &salt,
            ARGON2_M_COST_KIB,
            ARGON2_T_COST,
            ARGON2_P_COST,
        )?;
        let nonce = draw_fresh_nonce(None)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .map_err(|_| WalletError::Crypto("wallet AEAD encryption failed".into()))?;
        if let Ok(mut guard) = self.cached_key.lock() {
            *guard = Some(CachedArgon2Key {
                salt,
                key,
                last_nonce: Some(nonce),
                saves_with_salt: 1,
            });
        }
        Ok((salt, nonce, ciphertext))
    }
}

fn draw_fresh_nonce(prev: Option<[u8; 12]>) -> WalletResult<[u8; 12]> {
    let mut nonce = [0u8; 12];
    for _ in 0..MAX_NONCE_DRAW_ATTEMPTS {
        OsRng.fill_bytes(&mut nonce);
        if prev != Some(nonce) {
            return Ok(nonce);
        }
    }
    Err(WalletError::Crypto(
        "CSPRNG failed to produce a distinct ChaCha20-Poly1305 nonce".into(),
    ))
}

fn decode_encrypted_fields(
    salt_hex: &str,
    nonce_hex: &str,
    ciphertext_hex: &str,
) -> WalletResult<([u8; 16], [u8; 12], Vec<u8>)> {
    let salt_raw =
        hex::decode(salt_hex).map_err(|e| WalletError::Crypto(format!("bad salt hex: {e}")))?;
    let salt: [u8; 16] = salt_raw
        .try_into()
        .map_err(|_| WalletError::Crypto("invalid salt length".into()))?;
    let nonce_raw =
        hex::decode(nonce_hex).map_err(|e| WalletError::Crypto(format!("bad nonce hex: {e}")))?;
    let nonce: [u8; 12] = nonce_raw
        .try_into()
        .map_err(|_| WalletError::Crypto("invalid nonce length".into()))?;
    let ct = hex::decode(ciphertext_hex)
        .map_err(|e| WalletError::Crypto(format!("bad ciphertext hex: {e}")))?;
    Ok((salt, nonce, ct))
}

fn decrypt_json_value<T: DeserializeOwned>(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ct: &[u8],
) -> WalletResult<T> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let pt = Zeroizing::new(cipher.decrypt(Nonce::from_slice(nonce), ct).map_err(|_| {
        WalletError::Crypto("wallet decryption failed (wrong passphrase or tampered file)".into())
    })?);
    serde_json::from_slice(pt.as_slice())
        .map_err(|e| WalletError::Storage(format!("corrupt decrypted wallet: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple_cash_core::generate_mnemonic_24;

    #[test]
    fn encrypted_wallet_argon2id_roundtrip_and_wrong_passphrase_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let mnemonic = generate_mnemonic_24().unwrap().to_string();
        let mut data = WalletData::new(
            Network::Devnet,
            mnemonic.clone(),
            DEFAULT_SOFT_BALANCE_CAP_GRAINS,
        );
        let fed = [0x42u8; 32];
        assert_eq!(data.counters.allocate_next(&fed, 0).unwrap(), 0);
        assert_eq!(data.counters.allocate_next(&fed, 0).unwrap(), 1);

        let store = WalletStore::new(dir.path(), Some("correct-horse-battery".into()));
        store.save(&data).unwrap();

        // Confirm Argon2id envelope format on disk.
        let raw_json = fs::read_to_string(store.path()).unwrap();
        assert!(
            raw_json.contains("encrypted_argon2id_cha_cha20_poly1305")
                || raw_json.contains("argon2id")
        );

        let loaded = store.load().unwrap();
        assert_eq!(loaded.mnemonic, mnemonic);
        assert_eq!(loaded.counters.peek(&fed, 0), 2);

        let wrong = WalletStore::new(dir.path(), Some("wrong-passphrase".into()));
        assert!(matches!(wrong.load(), Err(WalletError::Crypto(_))));

        let missing = WalletStore::new(dir.path(), None);
        assert!(matches!(missing.load(), Err(WalletError::Crypto(_))));
    }

    #[test]
    fn encrypted_wallet_caches_argon2id_key_with_fresh_nonce_every_save() {
        let dir = tempfile::tempdir().unwrap();
        let mnemonic = generate_mnemonic_24().unwrap().to_string();
        let mut data = WalletData::new(
            Network::Devnet,
            mnemonic.clone(),
            DEFAULT_SOFT_BALANCE_CAP_GRAINS,
        );
        let fed = [0x99u8; 32];

        let store = WalletStore::new(dir.path(), Some("session-cache-passphrase".into()));
        store.save(&data).unwrap();
        let env1: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(store.path()).unwrap()).unwrap();

        let _ = data.counters.allocate_next(&fed, 0).unwrap();
        store.save(&data).unwrap();
        let env2: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(store.path()).unwrap()).unwrap();

        // Same session reuses salt/derived key but MUST generate a fresh AEAD nonce!
        assert_eq!(env1["salt_hex"], env2["salt_hex"]);
        assert_ne!(env1["nonce_hex"], env2["nonce_hex"]);
        assert_ne!(env1["ciphertext_hex"], env2["ciphertext_hex"]);

        // A brand-new uncached WalletStore must decrypt cleanly using standard Argon2id format.
        let fresh_store = WalletStore::new(dir.path(), Some("session-cache-passphrase".into()));
        let loaded = fresh_store.load().unwrap();
        assert_eq!(loaded.mnemonic, mnemonic);
        assert_eq!(loaded.counters.peek(&fed, 0), 1);

        // Saving from the newly opened store reuses the loaded salt/key with another fresh nonce.
        let mut data2 = loaded;
        let _ = data2.counters.allocate_next(&fed, 0).unwrap();
        fresh_store.save(&data2).unwrap();
        let env3: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(fresh_store.path()).unwrap()).unwrap();
        assert_eq!(env2["salt_hex"], env3["salt_hex"]);
        assert_ne!(env2["nonce_hex"], env3["nonce_hex"]);

        let verify_store = WalletStore::new(dir.path(), Some("session-cache-passphrase".into()));
        assert_eq!(verify_store.load().unwrap().counters.peek(&fed, 0), 2);
    }

    #[test]
    fn legacy_wallet_json_without_send_counters_and_sent_tokens_deserializes_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let mnemonic = generate_mnemonic_24().unwrap().to_string();
        let legacy_json = serde_json::json!({
            "format": "plain",
            "data": {
                "version": 1,
                "network": "devnet",
                "mnemonic": mnemonic,
                "default_soft_balance_cap_grains": DEFAULT_SOFT_BALANCE_CAP_GRAINS,
                "counters": { "next_counters": {} },
                "federations": {},
                "notes": []
            }
        });
        let store = WalletStore::new(dir.path(), None);
        fs::write(
            store.path(),
            serde_json::to_vec_pretty(&legacy_json).unwrap(),
        )
        .unwrap();

        let loaded = store.load().unwrap();
        assert_eq!(loaded.mnemonic, mnemonic);
        assert!(!loaded.is_sub_seed());
        assert_eq!(loaded.subseed_index, None);
        assert!(loaded.sub_seed.is_none());
        assert_eq!(loaded.next_subseed_index, 1);
        assert!(loaded.subseed_allocation_confirmed);
        assert!(loaded.provisioned_subseeds.is_empty());

        // `subseed_allocation_confirmed = false` serializes explicitly and persists across reload.
        let mut unconfirmed = loaded.clone();
        unconfirmed.subseed_allocation_confirmed = false;
        let unconfirmed_dir = tempfile::tempdir().unwrap();
        let unconfirmed_store = WalletStore::new(unconfirmed_dir.path(), None);
        unconfirmed_store.save(&unconfirmed).unwrap();
        let raw_unconfirmed = fs::read_to_string(unconfirmed_store.path()).unwrap();
        assert!(raw_unconfirmed.contains("\"subseed_allocation_confirmed\": false"));
        assert!(
            !unconfirmed_store
                .load()
                .unwrap()
                .subseed_allocation_confirmed
        );
        assert!(loaded.sent_tokens.is_empty());
        assert_eq!(loaded.send_counters.peek(&[0x11u8; 32], 0), 0);
        // Debug redacts mnemonic.
        let dbg = format!("{loaded:?}");
        assert!(!dbg.contains(&mnemonic));
        assert!(dbg.contains("<redacted>"));

        // Legacy PendingSendRecord without `recipient_send_counter` also deserializes cleanly.
        let legacy_pending_send = serde_json::json!({
            "request_id": "swap_send_legacy",
            "fed_id": hex::encode([0x11u8; 32]),
            "suite_id": 1,
            "gateway_url": "https://mint.example.com",
            "in_tree_id": 0,
            "out_tree_id": 0,
            "input_note_ids": ["note_00000001"],
            "input_nullifiers": [hex::encode([0x22u8; 32])],
            "change_counter": 1,
            "change_amount": 10_000,
            "recipient_secret": hex::encode([0x33u8; 32]),
            "recipient_amount": 5_000,
            "recipient_lock_desc": null,
            "out_commitments": [hex::encode([0x44u8; 32])],
            "bind_digest": hex::encode([0x55u8; 32]),
            "recovery_hints": [],
            "fee_grains": 1,
            "memo": "legacy"
        });
        let parsed_ps: PendingSendRecord = serde_json::from_value(legacy_pending_send).unwrap();
        assert_eq!(parsed_ps.recipient_send_counter, None);
    }

    #[test]
    fn try_lock_fails_only_while_the_wallet_dir_is_locked() {
        let dir = tempfile::tempdir().unwrap();
        let held = WalletStore::try_lock_wallet_dir(dir.path(), true).unwrap();
        assert!(held.locks_other_processes());
        assert!(matches!(
            WalletStore::try_lock_wallet_dir(dir.path(), true),
            Err(WalletError::WalletInUse(_))
        ));
        // Another spelling of the same folder is the same wallet.
        let other_spelling = dir.path().join(".").join("x").join("..");
        fs::create_dir(dir.path().join("x")).unwrap();
        assert!(matches!(
            WalletStore::try_lock_wallet_dir(&other_spelling, true),
            Err(WalletError::WalletInUse(_))
        ));
        drop(held);
        // The same lock as the `scruple-cash` command takes.
        let held = WalletStore::lock_wallet_dir(dir.path()).unwrap();
        assert!(WalletStore::try_lock_wallet_dir(dir.path(), true).is_err());
        drop(held);
        assert!(WalletStore::try_lock_wallet_dir(dir.path(), true).is_ok());
    }

    #[test]
    fn a_failed_lock_or_unused_wallet_leaves_nothing_behind() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("wallet");

        // Without `create`, a missing folder is an error and stays missing.
        let err = WalletStore::try_lock_wallet_dir(&dir, false).unwrap_err();
        assert!(err.to_string().contains("no wallet at"), "{err}");
        assert!(!dir.exists());

        // A lock taken for a wallet that was never saved removes what it created.
        WalletStore::try_lock_wallet_dir(&dir, true)
            .unwrap()
            .discard_if_unused();
        assert!(!dir.exists());

        // Once a wallet is saved, discarding the lock keeps the folder and the wallet.
        let lock = WalletStore::try_lock_wallet_dir(&dir, true).unwrap();
        fs::write(dir.join(WALLET_STATE_FILE), b"{}").unwrap();
        lock.discard_if_unused();
        assert!(dir.join(WALLET_STATE_FILE).exists());
        assert!(WalletStore::try_lock_wallet_dir(&dir, false).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn the_lock_file_is_private_and_never_a_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("wallet");
        let lock = WalletStore::try_lock_wallet_dir(&dir, true).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join(WALLET_LOCK_FILE)), 0o600);
        drop(lock);

        // A symlink where the lock file goes is refused, and its target is never created.
        fs::remove_file(dir.join(WALLET_LOCK_FILE)).unwrap();
        let target = root.path().join("elsewhere");
        std::os::unix::fs::symlink(&target, dir.join(WALLET_LOCK_FILE)).unwrap();
        let err = WalletStore::try_lock_wallet_dir(&dir, false).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert!(!target.exists());
        assert!(WalletStore::lock_wallet_dir(&dir).is_err());
    }

    #[test]
    fn sub_seed_wallet_data_roundtrip_omits_mnemonic_and_redacts_debug() {
        let dir = tempfile::tempdir().unwrap();
        let sub_seed = [0x5Au8; SUBSEED_LEN];
        let data = WalletData::new_sub_seed(
            Network::Devnet,
            3,
            sub_seed,
            DEFAULT_SOFT_BALANCE_CAP_GRAINS,
        );
        assert!(data.is_sub_seed());
        assert!(data.mnemonic.is_empty());
        assert_eq!(data.resolve_root_seed().unwrap().as_ref(), &sub_seed);

        let dbg = format!("{data:?}");
        assert!(!dbg.contains(&hex::encode(sub_seed)));
        assert!(dbg.contains("<redacted>"));

        let store = WalletStore::new(dir.path(), None);
        store.save(&data).unwrap();
        let raw = fs::read_to_string(store.path()).unwrap();
        assert!(!raw.contains("\"mnemonic\""));
        assert!(raw.contains("\"subseed_index\": 3"));

        let loaded = store.load().unwrap();
        assert!(loaded.is_sub_seed());
        assert!(loaded.mnemonic.is_empty());
        assert_eq!(loaded.subseed_index, Some(3));
        assert_eq!(loaded.resolve_root_seed().unwrap().as_ref(), &sub_seed);

        // Encrypted roundtrip works identically.
        let enc_dir = tempfile::tempdir().unwrap();
        let enc_store = WalletStore::new(enc_dir.path(), Some("subseed-pass".into()));
        enc_store.save(&data).unwrap();
        let enc_raw = fs::read_to_string(enc_store.path()).unwrap();
        assert!(!enc_raw.contains(&hex::encode(sub_seed)));
        let enc_loaded = enc_store.load().unwrap();
        assert_eq!(enc_loaded.subseed_index, Some(3));
        assert_eq!(enc_loaded.resolve_root_seed().unwrap().as_ref(), &sub_seed);
    }

    #[test]
    fn resolve_root_seed_rejects_corrupt_key_material_combinations() {
        let mnemonic = generate_mnemonic_24().unwrap().to_string();

        // Neither mnemonic nor sub-seed.
        let mut neither = WalletData::new(Network::Devnet, String::new(), 1);
        assert!(matches!(
            neither.resolve_root_seed(),
            Err(WalletError::Storage(_))
        ));

        // Both mnemonic and sub-seed.
        let mut both = WalletData::new(Network::Devnet, mnemonic.clone(), 1);
        both.subseed_index = Some(1);
        both.sub_seed = Some(Zeroizing::new([0x11; SUBSEED_LEN]));
        assert!(matches!(
            both.resolve_root_seed(),
            Err(WalletError::Storage(_))
        ));

        // Mnemonic + only subseed_index.
        let mut both_partial = WalletData::new(Network::Devnet, mnemonic, 1);
        both_partial.subseed_index = Some(1);
        assert!(matches!(
            both_partial.resolve_root_seed(),
            Err(WalletError::Storage(_))
        ));

        // Sub-seed index without seed bytes.
        neither.subseed_index = Some(1);
        assert!(matches!(
            neither.resolve_root_seed(),
            Err(WalletError::Storage(_))
        ));

        // Seed bytes without subseed_index.
        let mut seed_only = WalletData::new(Network::Devnet, String::new(), 1);
        seed_only.sub_seed = Some(Zeroizing::new([0x22; SUBSEED_LEN]));
        assert!(matches!(
            seed_only.resolve_root_seed(),
            Err(WalletError::Storage(_))
        ));

        // Index 0 rejected.
        let zero_idx = WalletData::new_sub_seed(Network::Devnet, 0, [0x22; SUBSEED_LEN], 1);
        assert!(matches!(
            zero_idx.resolve_root_seed(),
            Err(WalletError::Core(CoreError::InvalidSubSeedIndex(0)))
        ));

        // All-zero sub-seed rejected.
        let zero_seed = WalletData::new_sub_seed(Network::Devnet, 1, [0u8; SUBSEED_LEN], 1);
        assert!(matches!(
            zero_seed.resolve_root_seed(),
            Err(WalletError::Core(CoreError::InvalidSubSeedToken(
                "sub-seed is all zero"
            )))
        ));
    }
}
