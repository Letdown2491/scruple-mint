//! Persistent multi-federation wallet storage with monotonic HD counters per
//! `(federation_id, tree_id)`, write-ahead pending records (`PendingSend`, `PendingMelt`,
//! `PendingReceive`, `PendingMint`), `fsync`-hardened atomic on-disk writes, and Argon2id +
//! ChaCha20-Poly1305 passphrase encryption.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use scruple_cash_core::{
    compute_commitment, compute_note_id, compute_nullifier, FederationInfo, Hash32, MeltState,
    MerklePath, MerkleSubtreeResponse, MintQuote, MonotonicCounterTracker, Network, Note,
    RecoveryHintEnvelope, SwapResponse,
};

use crate::error::{WalletError, WalletResult};

/// Default wallet data filename inside `--wallet-dir`.
pub const WALLET_STATE_FILE: &str = "wallet.json";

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
    #[serde(with = "hex_arr32")]
    pub fed_id: Hash32,
    pub tree_id: u32,
    pub leaf_index: u32,
    pub amount: u64,
    #[serde(with = "hex_arr32")]
    pub lock_hash: Hash32,
    #[serde(default, with = "opt_hex_bytes")]
    pub lock_desc: Option<Vec<u8>>,
    #[serde(with = "hex_arr32")]
    pub secret: Hash32,
    /// `Some(counter)` for deterministic `scruple-ecash-hd-v1` seed-derived notes.
    pub hd_counter: Option<u32>,
    pub state: WalletNoteState,
    #[serde(default)]
    pub cached_path: Option<MerklePath>,
    #[serde(default, with = "opt_hex_arr32")]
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
    #[serde(with = "hex_arr32")]
    pub fed_id: Hash32,
    pub tree_id: u32,
    pub amount: u64,
    #[serde(with = "hex_arr32")]
    pub lock_hash: Hash32,
    #[serde(with = "hex_arr32")]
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
    #[serde(with = "hex_arr32")]
    pub fed_id: Hash32,
    pub quote: MintQuote,
    /// Allocated `(tree_id, hd_counter)` for idempotent retry of `POST /v1/mint/xsl`.
    #[serde(default)]
    pub allocated_counter: Option<(u32, u32)>,
}

/// Write-ahead persisted record for an in-flight `send` swap, written & `fsync`ed BEFORE proving
/// or calling `POST /v1/swap` so lost HTTP responses never orphan recipient bearer notes or change.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingSendRecord {
    pub request_id: String,
    #[serde(with = "hex_arr32")]
    pub fed_id: Hash32,
    pub suite_id: u8,
    pub gateway_url: String,
    pub in_tree_id: u32,
    pub out_tree_id: u32,
    pub input_note_ids: Vec<String>,
    #[serde(with = "hex_arr32_vec")]
    pub input_nullifiers: Vec<Hash32>,
    pub change_counter: Option<u32>,
    pub change_amount: u64,
    #[serde(with = "hex_arr32")]
    pub recipient_secret: Hash32,
    pub recipient_amount: u64,
    #[serde(default, with = "opt_hex_bytes")]
    pub recipient_lock_desc: Option<Vec<u8>>,
    #[serde(with = "hex_arr32_vec")]
    pub out_commitments: Vec<Hash32>,
    #[serde(with = "hex_arr32")]
    pub bind_digest: Hash32,
    #[serde(default)]
    pub recovery_hints: Vec<RecoveryHintEnvelope>,
    pub fee_grains: u64,
    pub memo: String,
}

/// Mode under which a persisted `PendingReceiveRecord` should be resumed by `recover_pending()`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PendingReceiveMode {
    #[default]
    Plain,
    HtlcClaim {
        #[serde(with = "hex_arr32")]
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
    #[serde(default, with = "hex_arr32_vec")]
    pub out_commitments: Vec<Hash32>,
    #[serde(default, with = "opt_hex_arr32")]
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
    #[serde(with = "hex_arr32")]
    pub fed_id: Hash32,
    pub in_tree_id: u32,
    pub out_tree_id: u32,
    pub target_address: String,
    pub amount_grains: u64,
    pub fee_reserve_grains: u64,
    pub input_note_ids: Vec<String>,
    #[serde(default, with = "hex_arr32_vec")]
    pub input_nullifiers: Vec<Hash32>,
    pub pending_change_notes: Vec<PendingOutputNote>,
    pub pending_refund_note: Option<PendingOutputNote>,
    #[serde(default, with = "opt_hex_arr32")]
    pub refund_note_id: Option<Hash32>,
    #[serde(default, with = "opt_hex_arr32")]
    pub refund_lock_hash: Option<Hash32>,
    #[serde(default)]
    pub refund_recovery_hint: Option<RecoveryHintEnvelope>,
    #[serde(default, with = "hex_arr32_vec")]
    pub out_commitments: Vec<Hash32>,
    #[serde(default, with = "hex_arr32")]
    pub bind_digest: Hash32,
    #[serde(default)]
    pub recovery_hints: Vec<RecoveryHintEnvelope>,
    /// `false` until `POST /v1/melt/xsl` returns a response (allows `recover_pending` to retry!).
    #[serde(default = "default_true")]
    pub submitted: bool,
    pub state: MeltState,
    #[serde(default, with = "opt_hex_arr32")]
    pub l1_txid: Option<Hash32>,
}

fn default_true() -> bool {
    true
}

/// Persisted HTLC preimage secret created by this wallet when generating an HTLC invoice.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HtlcSecretRecord {
    #[serde(with = "hex_arr32")]
    pub htlc_digest: Hash32,
    #[serde(with = "hex_arr32")]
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
    #[serde(with = "hex_arr32")]
    pub fed_id: Hash32,
    pub monitor_until_unix: u64,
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
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletData {
    pub version: u8,
    pub network: Network,
    pub mnemonic: String,
    pub default_soft_balance_cap_grains: u64,
    /// Monotonic HD derivation counters per `(federation_id, tree_id)`. NEVER resets backward!
    pub counters: MonotonicCounterTracker,
    /// Joined federations keyed by lowercase hex `federation_id`.
    pub federations: BTreeMap<String, FederationRecord>,
    /// All tracked notes across all joined federations.
    pub notes: Vec<WalletNote>,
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
    #[serde(default)]
    pub next_local_seq: u64,
}

impl WalletData {
    pub fn new(network: Network, mnemonic: String, default_soft_balance_cap_grains: u64) -> Self {
        Self {
            version: 1,
            network,
            mnemonic,
            default_soft_balance_cap_grains,
            counters: MonotonicCounterTracker::new(),
            federations: BTreeMap::new(),
            notes: Vec::new(),
            pending_mint_quotes: BTreeMap::new(),
            recent_issued_mint_quotes: BTreeMap::new(),
            pending_sends: BTreeMap::new(),
            pending_melts: BTreeMap::new(),
            pending_receives: BTreeMap::new(),
            completed_receives: BTreeMap::new(),
            htlc_secrets: BTreeMap::new(),
            next_local_seq: 1,
        }
    }

    pub fn allocate_local_id(&mut self, prefix: &str) -> String {
        let seq = self.next_local_seq;
        self.next_local_seq = self.next_local_seq.saturating_add(1);
        format!("{prefix}_{seq:08x}")
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case")]
enum DiskEnvelope {
    Plain {
        data: Box<WalletData>,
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

/// On-disk wallet persistence manager with `fsync`-hardened atomic writes and optional Argon2id +
/// ChaCha20-Poly1305 passphrase encryption.
#[derive(Debug, Clone)]
pub struct WalletStore {
    path: PathBuf,
    passphrase: Option<Zeroizing<String>>,
}

impl WalletStore {
    pub fn new(wallet_dir: impl AsRef<Path>, passphrase: Option<String>) -> Self {
        Self {
            path: wallet_dir.as_ref().join(WALLET_STATE_FILE),
            passphrase: passphrase.filter(|p| !p.is_empty()).map(Zeroizing::new),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn exists(&self) -> bool {
        self.path.is_file()
    }

    /// Acquire an exclusive advisory lock on `<wallet_dir>/wallet.lock` to serialize concurrent
    /// `scruple-cash` CLI processes touching the same wallet directory (#5).
    pub fn lock_wallet_dir(wallet_dir: impl AsRef<Path>) -> WalletResult<File> {
        let dir = wallet_dir.as_ref();
        fs::create_dir_all(dir).map_err(|e| WalletError::Storage(e.to_string()))?;
        let lock_path = dir.join("wallet.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| {
                WalletError::Storage(format!(
                    "failed to open wallet lock file {}: {e}",
                    lock_path.display()
                ))
            })?;
        file.lock().map_err(|e| {
            WalletError::Storage(format!(
                "failed to lock wallet file {}: {e}",
                lock_path.display()
            ))
        })?;
        Ok(file)
    }

    pub fn save(&self, data: &WalletData) -> WalletResult<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| WalletError::Storage(e.to_string()))?;
        }

        let envelope = match &self.passphrase {
            Some(pass) => {
                let plaintext = Zeroizing::new(
                    serde_json::to_vec(data)
                        .map_err(|e| WalletError::Storage(format!("serialize wallet: {e}")))?,
                );
                let mut salt = [0u8; 16];
                let mut nonce = [0u8; 12];
                OsRng.fill_bytes(&mut salt);
                OsRng.fill_bytes(&mut nonce);
                let key = derive_wallet_enc_key_argon2id(
                    pass.as_str(),
                    &salt,
                    ARGON2_M_COST_KIB,
                    ARGON2_T_COST,
                    ARGON2_P_COST,
                )?;
                let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
                let ciphertext = cipher
                    .encrypt(Nonce::from_slice(&nonce), plaintext.as_slice())
                    .map_err(|_| WalletError::Crypto("wallet AEAD encryption failed".into()))?;
                DiskEnvelope::EncryptedArgon2idChaCha20Poly1305 {
                    salt_hex: hex::encode(salt),
                    nonce_hex: hex::encode(nonce),
                    ciphertext_hex: hex::encode(ciphertext),
                    m_cost_kib: ARGON2_M_COST_KIB,
                    t_cost: ARGON2_T_COST,
                    p_cost: ARGON2_P_COST,
                }
            }
            None => DiskEnvelope::Plain {
                data: Box::new(data.clone()),
            },
        };

        let bytes = Zeroizing::new(
            serde_json::to_vec_pretty(&envelope)
                .map_err(|e| WalletError::Storage(format!("encode wallet file: {e}")))?,
        );

        // Unique per-process/per-save temp file so concurrent saves never truncate each other (#5).
        let rand_suffix = OsRng.next_u64();
        let pid = std::process::id();
        let tmp = self.path.with_file_name(format!(
            ".{}.{pid}.{rand_suffix:016x}.tmp",
            WALLET_STATE_FILE
        ));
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
        let bytes = Zeroizing::new(fs::read(&self.path).map_err(|e| {
            WalletError::Storage(format!(
                "failed to open wallet at {}: {e}",
                self.path.display()
            ))
        })?);
        let envelope: DiskEnvelope = serde_json::from_slice(bytes.as_slice())
            .map_err(|e| WalletError::Storage(format!("corrupt wallet file: {e}")))?;

        match envelope {
            DiskEnvelope::Plain { data } => Ok(*data),
            DiskEnvelope::EncryptedArgon2idChaCha20Poly1305 {
                salt_hex,
                nonce_hex,
                ciphertext_hex,
                m_cost_kib,
                t_cost,
                p_cost,
            } => {
                let pass = self.passphrase.as_ref().ok_or_else(|| {
                    WalletError::Crypto("wallet is encrypted; provide --passphrase".into())
                })?;
                let (salt, nonce, ct) =
                    decode_encrypted_fields(&salt_hex, &nonce_hex, &ciphertext_hex)?;
                let key = derive_wallet_enc_key_argon2id(
                    pass.as_str(),
                    &salt,
                    m_cost_kib,
                    t_cost,
                    p_cost,
                )?;
                decrypt_wallet_json(&key, &nonce, &ct)
            }
            DiskEnvelope::EncryptedChaCha20Poly1305 {
                salt_hex,
                nonce_hex,
                ciphertext_hex,
            } => {
                let pass = self.passphrase.as_ref().ok_or_else(|| {
                    WalletError::Crypto("wallet is encrypted; provide --passphrase".into())
                })?;
                let (salt, nonce, ct) =
                    decode_encrypted_fields(&salt_hex, &nonce_hex, &ciphertext_hex)?;
                let key = derive_wallet_enc_key_legacy(pass.as_str(), &salt);
                decrypt_wallet_json(&key, &nonce, &ct)
            }
        }
    }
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

fn decrypt_wallet_json(key: &[u8; 32], nonce: &[u8; 12], ct: &[u8]) -> WalletResult<WalletData> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let pt = Zeroizing::new(cipher.decrypt(Nonce::from_slice(nonce), ct).map_err(|_| {
        WalletError::Crypto("wallet decryption failed (wrong passphrase or tampered file)".into())
    })?);
    serde_json::from_slice(pt.as_slice())
        .map_err(|e| WalletError::Storage(format!("corrupt decrypted wallet: {e}")))
}

mod hex_arr32 {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(val))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let st = String::deserialize(d)?;
        let raw = hex::decode(&st).map_err(D::Error::custom)?;
        raw.try_into()
            .map_err(|_| D::Error::custom("expected 32-byte hex string"))
    }
}

mod hex_arr32_vec {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &[[u8; 32]], s: S) -> Result<S::Ok, S::Error> {
        let hexes: Vec<String> = val.iter().map(hex::encode).collect();
        serde::Serialize::serialize(&hexes, s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
        let hexes = Vec::<String>::deserialize(d)?;
        hexes
            .into_iter()
            .map(|st| {
                let raw = hex::decode(&st).map_err(D::Error::custom)?;
                raw.try_into()
                    .map_err(|_| D::Error::custom("expected 32-byte hex string"))
            })
            .collect()
    }
}

mod opt_hex_arr32 {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &Option<[u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
        match val {
            Some(v) => s.serialize_some(&hex::encode(v)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
        let opt = Option::<String>::deserialize(d)?;
        match opt {
            None => Ok(None),
            Some(st) => {
                let raw = hex::decode(&st).map_err(D::Error::custom)?;
                let arr: [u8; 32] = raw
                    .try_into()
                    .map_err(|_| D::Error::custom("expected 32-byte hex string"))?;
                Ok(Some(arr))
            }
        }
    }
}

mod opt_hex_bytes {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match val {
            Some(v) => s.serialize_some(&hex::encode(v)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let opt = Option::<String>::deserialize(d)?;
        match opt {
            None => Ok(None),
            Some(st) => hex::decode(&st).map(Some).map_err(D::Error::custom),
        }
    }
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
}
