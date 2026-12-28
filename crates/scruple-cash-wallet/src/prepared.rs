//! SIP-0002 §3.6 / §8.6 Prepared Receive Secrets — seedless bearer swap-on-receipt (Issue #24).
//!
//! Enables locked wallets (e.g. mobile wallets storing their BIP-39 mnemonic or SIP-0003 sub-seed
//! behind biometrics) to receive incoming plain bearer `scashA...` tokens and execute mandatory
//! STARK swap-on-receipt immediately **without unlocking the seed**, while keeping received notes
//! 100% deterministic and recoverable from the user's seed via standard `/v1/restore`.
//!
//! # Security Boundary (SIP-0002 §3.6 & §8.6)
//! - Compromising [`PreparedReceiveStore`] NEVER exposes `master_seed_64`, other HD counters,
//!   P2PK/HTLC SQIsign keys, or L1 mint-claim keys.
//! - **Post-import bearer exposure:** A prepared `secret_i` remains the permanent bearer spend
//!   secret of the note received into it **even after verified import into the full wallet**,
//!   until that note is spent or rotated to a fresh unlocked counter.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use scruple_cash_core::serde_hex::{hex32, hex32_vec};
use scruple_cash_core::{
    compute_commitment, compute_note_id, compute_nullifier, compute_swap_bind_digest,
    decrypt_recovery_hint, derive_hint_tag, FederationInfo, Hash32, LockDescriptor, MerklePath,
    MerkleRootResponse, MerkleSubtreeResponse, Network, NullifierState, RecoveryHintEnvelope,
    SwapResponse, TokenV1, BEARER_LOCK_HASH, MAX_SWAP_INPUTS, SUITE_PQ_STARK_BLAKE3,
};
use scruple_cash_zk::OutputNoteWitness;

use crate::attest::{verify_federation_info, verify_swap_response_and_root, VerifiedMerkleRoot};
use crate::client::{build_http_client, build_privacy_http_client, FederationClient};
use crate::error::{UnlockRequiredReason, WalletError, WalletResult};
use crate::storage::{WalletData, WalletDirLock, WalletNote, WalletNoteState, WalletStore};
use crate::wallet::{
    checkstate_quorum_agreed_for_client, compute_completed_receive_key, derive_output_from_secret,
    derive_receive_request_id_from_secret, evict_oldest_if_over,
    fetch_attested_latest_root_with_client, fetch_quorum_verified_info_for_network,
    fetch_verified_subtree_path_for_fed, is_tree_rotation_rejection,
    prepare_input_witnesses_for_fed, prove_and_build_swap, restore_hints_union_for_client,
    reverify_root_if_guardians_changed, validate_swap_fee, InputNoteSpec, SUBTREE_BUCKET_SIZE,
};

/// Maximum number of unused prepared receive secrets per `(federation_id, tree_id)`.
/// Strictly bounded well below `DEFAULT_RESTORE_GAP_LIMIT = 200` (SIP-0002 §3.6).
pub const MAX_PREPARED_RECEIVE_SECRETS: usize = 32;

/// State filename persisted inside a [`PreparedReceiveStore`] directory.
pub const PREPARED_RECEIVE_STATE_FILE: &str = "prepared_receive.json";

const PREPARED_BUNDLE_VERSION_V1: u8 = 1;
const MAX_COMPLETED_PREPARED_RECEIVES: usize = 64;

/// Zeroizing lowercase-hex serde codec for a 32-byte note secret.
/// Never quotes secret input in error messages.
mod zeroizing_hex32 {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    use scruple_cash_core::Hash32;

    pub fn serialize<S: Serializer>(
        secret: &Zeroizing<Hash32>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut buf = Zeroizing::new([0u8; 64]);
        hex::encode_to_slice(secret.as_ref(), buf.as_mut())
            .expect("stack hex buffer length matches 64");
        let s = std::str::from_utf8(buf.as_ref()).expect("hex encoding is valid ASCII");
        serializer.serialize_str(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<Hash32>, D::Error> {
        let hex_str = Zeroizing::new(String::deserialize(deserializer)?);
        let mut out = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(hex_str.trim(), out.as_mut()).map_err(|_| {
            serde::de::Error::custom("expected 32-byte (64-hex) prepared receive secret")
        })?;
        Ok(out)
    }
}

/// Verified trust snapshot pinned while the full wallet is unlocked so seedless receive never
/// silently auto-joins untrusted federations or relaxes BFT / attestation / soft-cap guarantees.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreparedFederationSnapshot {
    pub info: FederationInfo,
    pub guardian_urls: Vec<String>,
    pub last_attested_epoch_id: u64,
    pub last_attested_epoch_timestamp: u64,
    pub soft_balance_cap_grains: u64,
    pub current_unspent_grains: u64,
    #[serde(default)]
    pub cached_subtrees: BTreeMap<String, MerkleSubtreeResponse>,
}

/// Single pre-derived deterministic note secret explicitly bound to `(fed_id, tree_id, counter)`.
///
/// Zeroized on drop and redacted in `Debug` output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PreparedReceiveSecret {
    #[zeroize(skip)]
    #[serde(with = "hex32")]
    pub fed_id: Hash32,
    #[zeroize(skip)]
    pub tree_id: u32,
    #[zeroize(skip)]
    pub counter: u32,
    #[serde(with = "zeroizing_hex32")]
    pub secret: Zeroizing<Hash32>,
}

impl fmt::Debug for PreparedReceiveSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedReceiveSecret")
            .field("fed_id", &hex::encode(self.fed_id))
            .field("tree_id", &self.tree_id)
            .field("counter", &self.counter)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Transferable bundle produced by `Wallet::prepare_receive_secrets` and ingested by
/// [`PreparedReceiveStore::store_bundle`]. Redacts all secrets in `Debug`.
#[derive(Clone, Serialize, Deserialize)]
pub struct PreparedReceiveBundle {
    pub version: u8,
    pub network: Network,
    pub federation: PreparedFederationSnapshot,
    pub secrets: Vec<PreparedReceiveSecret>,
}

impl fmt::Debug for PreparedReceiveBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedReceiveBundle")
            .field("version", &self.version)
            .field("network", &self.network)
            .field(
                "federation_id",
                &hex::encode(self.federation.info.federation_id),
            )
            .field("active_tree_id", &self.federation.info.trees.active_tree_id)
            .field("secrets_count", &self.secrets.len())
            .finish()
    }
}

impl PreparedReceiveBundle {
    /// Serialize this bundle to JSON inside a `Zeroizing<String>` buffer.
    pub fn to_json_zeroizing(&self) -> WalletResult<Zeroizing<String>> {
        serde_json::to_string(self)
            .map(Zeroizing::new)
            .map_err(|e| WalletError::Storage(format!("serialize prepared receive bundle: {e}")))
    }

    /// Deserialize a [`PreparedReceiveBundle`] from JSON without echoing secret fields on error.
    pub fn from_json(json: &str) -> WalletResult<Self> {
        let bundle: Self = serde_json::from_str(json).map_err(|_| {
            WalletError::InvalidArgument("invalid prepared receive bundle JSON".into())
        })?;
        bundle.validate()?;
        Ok(bundle)
    }

    pub fn validate(&self) -> WalletResult<()> {
        if self.version != PREPARED_BUNDLE_VERSION_V1 {
            return Err(WalletError::InvalidArgument(format!(
                "unsupported prepared receive bundle version {}",
                self.version
            )));
        }
        if self.federation.info.network != self.network {
            return Err(WalletError::NetworkMismatch {
                expected: self.network.to_string(),
                actual: self.federation.info.network.to_string(),
            });
        }
        verify_federation_info(&self.federation.info)?;
        if self.federation.guardian_urls.is_empty() {
            return Err(WalletError::InvalidFederation(
                "prepared federation snapshot must include at least one guardian URL".into(),
            ));
        }
        if self.secrets.len() > MAX_PREPARED_RECEIVE_SECRETS {
            return Err(WalletError::InvalidArgument(format!(
                "prepared receive bundle contains {} secrets, exceeding MAX_PREPARED_RECEIVE_SECRETS ({MAX_PREPARED_RECEIVE_SECRETS})",
                self.secrets.len()
            )));
        }
        let expected_fed = self.federation.info.federation_id;
        for sec in &self.secrets {
            if sec.fed_id != expected_fed {
                return Err(WalletError::InvalidArgument(
                    "prepared receive secret fed_id does not match bundle federation_id".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Receipt emitted by [`PreparedReceiveStore::receive`] for verified import into the full wallet
/// via `Wallet::import_prepared_receive` upon unlock. Redacts `note.secret` in `Debug`.
#[derive(Clone, Serialize, Deserialize)]
pub struct PreparedReceiveReceipt {
    pub id: String,
    pub note: WalletNote,
    pub swap_response: SwapResponse,
    pub counter: u32,
    pub in_tree_id: u32,
    #[serde(with = "hex32_vec")]
    pub input_nullifiers: Vec<Hash32>,
    pub updated_attested_epoch_id: u64,
    pub updated_attested_epoch_timestamp: u64,
    /// ML-DSA-65 attested Merkle root response backing `note.cached_anchor_root` when a concurrent
    /// append advanced the root past `swap_response.new_root`.
    #[serde(default)]
    pub attested_root: Option<MerkleRootResponse>,
}

impl fmt::Debug for PreparedReceiveReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedReceiveReceipt")
            .field("id", &self.id)
            .field("fed_id", &hex::encode(self.note.fed_id))
            .field("tree_id", &self.note.tree_id)
            .field("leaf_index", &self.note.leaf_index)
            .field("amount", &self.note.amount)
            .field("counter", &self.counter)
            .field("in_tree_id", &self.in_tree_id)
            .field("note_secret", &"<redacted>")
            .field("updated_attested_epoch_id", &self.updated_attested_epoch_id)
            .field(
                "updated_attested_epoch_timestamp",
                &self.updated_attested_epoch_timestamp,
            )
            .finish()
    }
}

impl PreparedReceiveReceipt {
    /// Serialize this receipt to JSON inside a `Zeroizing<String>` buffer.
    pub fn to_json_zeroizing(&self) -> WalletResult<Zeroizing<String>> {
        serde_json::to_string(self)
            .map(Zeroizing::new)
            .map_err(|e| WalletError::Storage(format!("serialize prepared receive receipt: {e}")))
    }

    /// Deserialize a [`PreparedReceiveReceipt`] from JSON without echoing secret fields on error.
    pub fn from_json(json: &str) -> WalletResult<Self> {
        serde_json::from_str(json).map_err(|_| {
            WalletError::InvalidArgument("invalid prepared receive receipt JSON".into())
        })
    }
}

/// Summary returned by [`PreparedReceiveStore::recover_pending`].
#[derive(Debug, Clone, Default)]
pub struct PreparedReceiveRecoverySummary {
    pub recovered_receipts: Vec<PreparedReceiveReceipt>,
    pub errors: Vec<String>,
    /// WAL keys confirmed dead (prepared output never committed via `/v1/restore` AND an input
    /// nullifier was quorum-confirmed `Spent | Pruned` via `/v1/checkstate`) and cleaned up while
    /// preserving their `(fed_id, out_tree_id, counter)` slots permanently in `consumed_counters`.
    pub abandoned_keys: Vec<String>,
}

/// Pre-swap WAL record persisted & `fsync`ed BEFORE proving or calling `POST /v1/swap`.
#[derive(Clone, Serialize, Deserialize)]
struct PendingPreparedReceiveRecord {
    #[serde(with = "hex32")]
    fed_id: Hash32,
    in_tree_id: u32,
    out_tree_id: u32,
    counter: u32,
    #[serde(with = "zeroizing_hex32")]
    secret: Zeroizing<Hash32>,
    request_id: String,
    token_str: String,
    fee_grains: u64,
    out_amount: u64,
    #[serde(with = "hex32_vec")]
    input_nullifiers: Vec<Hash32>,
    #[serde(with = "hex32_vec")]
    out_commitments: Vec<Hash32>,
    #[serde(with = "hex32")]
    bind_digest: Hash32,
    recovery_hints: Vec<RecoveryHintEnvelope>,
}

impl fmt::Debug for PendingPreparedReceiveRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingPreparedReceiveRecord")
            .field("fed_id", &hex::encode(self.fed_id))
            .field("in_tree_id", &self.in_tree_id)
            .field("out_tree_id", &self.out_tree_id)
            .field("counter", &self.counter)
            .field("request_id", &self.request_id)
            .field("secret", &"<redacted>")
            .field("token_str", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct CompletedPreparedReceiveRecord {
    receipt: PreparedReceiveReceipt,
    recorded_seq: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct PreparedReceiveData {
    version: u8,
    network: Network,
    #[serde(default)]
    federations: BTreeMap<String, PreparedFederationSnapshot>,
    #[serde(default)]
    available_secrets: Vec<PreparedReceiveSecret>,
    /// Counters already popped (in WAL or completed) keyed by `"{fed_id_hex}:{tree_id}"`.
    /// Prevents `store_bundle` from ever re-inserting a consumed counter.
    #[serde(default)]
    consumed_counters: BTreeMap<String, Vec<u32>>,
    /// Pre-swap WAL keyed by `"{fed_id_hex}:{in_tree_id}:{nf0_hex}"`.
    #[serde(default)]
    pending_receives: BTreeMap<String, PendingPreparedReceiveRecord>,
    /// Idempotent replay cache keyed by `compute_completed_receive_key(...)`.
    #[serde(default)]
    completed_receives: BTreeMap<String, CompletedPreparedReceiveRecord>,
    /// Unacknowledged receipts awaiting `Wallet::import_prepared_receive` + `acknowledge_imported`.
    #[serde(default)]
    pending_receipts: BTreeMap<String, PreparedReceiveReceipt>,
    #[serde(default = "default_seq")]
    next_local_seq: u64,
}

fn default_seq() -> u64 {
    1
}

impl fmt::Debug for PreparedReceiveData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedReceiveData")
            .field("version", &self.version)
            .field("network", &self.network)
            .field("federations_count", &self.federations.len())
            .field("available_secrets_count", &self.available_secrets.len())
            .field("pending_receives_count", &self.pending_receives.len())
            .field("pending_receipts_count", &self.pending_receipts.len())
            .finish()
    }
}

impl PreparedReceiveData {
    fn new(network: Network) -> Self {
        Self {
            version: PREPARED_BUNDLE_VERSION_V1,
            network,
            federations: BTreeMap::new(),
            available_secrets: Vec::new(),
            consumed_counters: BTreeMap::new(),
            pending_receives: BTreeMap::new(),
            completed_receives: BTreeMap::new(),
            pending_receipts: BTreeMap::new(),
            next_local_seq: 1,
        }
    }

    fn allocate_local_id(&mut self, prefix: &str) -> String {
        let seq = self.next_local_seq;
        self.next_local_seq = self.next_local_seq.saturating_add(1);
        format!("{prefix}_{seq:08x}")
    }

    fn record_consumed_counter(&mut self, fed_id: &Hash32, tree_id: u32, counter: u32) {
        let rkey = WalletData::reserved_receive_key(fed_id, tree_id);
        let consumed = self.consumed_counters.entry(rkey).or_default();
        if !consumed.contains(&counter) {
            consumed.push(counter);
            consumed.sort_unstable();
        }
    }
}

/// Durable, directory-locked seedless bearer receiver holding ONLY pre-derived one-way
/// `PreparedReceiveSecret`s and pinned verified federation trust snapshots (ZERO seed/mnemonic).
///
/// Store in a **separate directory** from the biometric/passphrase-gated `wallet.json`, optionally
/// encrypted with a separate non-biometric passphrase (e.g. standard Android Keystore).
pub struct PreparedReceiveStore {
    store: WalletStore,
    data: PreparedReceiveData,
    http_client: OnceLock<reqwest::Client>,
    privacy_http_client: OnceLock<reqwest::Client>,
    /// Held for the lifetime of this store so concurrent instances cannot reuse a secret.
    /// Declared last so `data` drops before releasing the OS/process lock.
    _dir_lock: WalletDirLock,
}

impl fmt::Debug for PreparedReceiveStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedReceiveStore")
            .field("store", &self.store)
            .field("data", &self.data)
            .finish()
    }
}

impl PreparedReceiveStore {
    /// Open an existing prepared-receive store or create a new one in `store_dir`.
    ///
    /// Acquires an exclusive [`WalletDirLock`] (`WalletError::WalletInUse` if already open),
    /// enforces active `network` match, and encrypts on-disk state with Argon2id +
    /// ChaCha20-Poly1305 when `passphrase` is `Some` and non-empty.
    pub fn open_or_create(
        store_dir: impl AsRef<Path>,
        network: Network,
        passphrase: Option<String>,
    ) -> WalletResult<Self> {
        let dir_lock = WalletStore::try_lock_wallet_dir(store_dir.as_ref(), true)?;
        let store = WalletStore::with_file_name(
            store_dir.as_ref(),
            PREPARED_RECEIVE_STATE_FILE,
            passphrase,
        );
        let data = if store.exists() {
            match store.load_json::<PreparedReceiveData>() {
                Ok(loaded) => {
                    if loaded.network != network {
                        dir_lock.discard_if_unused_for(PREPARED_RECEIVE_STATE_FILE);
                        return Err(WalletError::NetworkMismatch {
                            expected: network.to_string(),
                            actual: loaded.network.to_string(),
                        });
                    }
                    loaded
                }
                Err(e) => {
                    dir_lock.discard_if_unused_for(PREPARED_RECEIVE_STATE_FILE);
                    return Err(e);
                }
            }
        } else {
            let fresh = PreparedReceiveData::new(network);
            if let Err(e) = store.save_json(&fresh) {
                dir_lock.discard_if_unused_for(PREPARED_RECEIVE_STATE_FILE);
                return Err(e);
            }
            fresh
        };
        Ok(Self {
            store,
            data,
            http_client: OnceLock::new(),
            privacy_http_client: OnceLock::new(),
            _dir_lock: dir_lock,
        })
    }

    pub fn network(&self) -> Network {
        self.data.network
    }

    fn save(&self) -> WalletResult<()> {
        self.store.save_json(&self.data)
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

    fn client_for(&self, fed_id: &Hash32) -> WalletResult<FederationClient> {
        let fed_key = hex::encode(fed_id);
        let snap = self
            .data
            .federations
            .get(&fed_key)
            .ok_or(WalletError::UnknownFederation(fed_key))?;
        FederationClient::with_http_clients(
            self.http_client()?,
            self.privacy_http_client()?,
            snap.guardian_urls.clone(),
        )
    }

    /// Merge a [`PreparedReceiveBundle`] exported by the unlocked wallet into this store.
    ///
    /// - Validates bundle schema, network match, and pinned `FederationInfo` (`3M > 2N` +
    ///   recomputed `federation_id`).
    /// - Preserves monotonic `last_attested_epoch_id` / `last_attested_epoch_timestamp` floors.
    /// - Deduplicates secrets by `(fed_id, tree_id, counter)` and NEVER re-adds any counter that
    ///   was already consumed or is currently in-flight in the pre-swap WAL.
    /// - Returns the number of newly added unused secrets.
    pub fn store_bundle(&mut self, bundle: PreparedReceiveBundle) -> WalletResult<usize> {
        bundle.validate()?;
        if bundle.network != self.data.network {
            return Err(WalletError::NetworkMismatch {
                expected: self.data.network.to_string(),
                actual: bundle.network.to_string(),
            });
        }

        let fed_id = bundle.federation.info.federation_id;
        let fed_key = hex::encode(fed_id);
        let mut incoming_snap = bundle.federation;
        if let Some(existing) = self.data.federations.get(&fed_key) {
            incoming_snap.last_attested_epoch_id = incoming_snap
                .last_attested_epoch_id
                .max(existing.last_attested_epoch_id);
            incoming_snap.last_attested_epoch_timestamp = incoming_snap
                .last_attested_epoch_timestamp
                .max(existing.last_attested_epoch_timestamp);
            // Preserve verified cached subtrees while adding any from the unlocked wallet.
            for (k, v) in &existing.cached_subtrees {
                incoming_snap
                    .cached_subtrees
                    .entry(k.clone())
                    .or_insert_with(|| v.clone());
            }
        }
        self.data.federations.insert(fed_key, incoming_snap);

        let mut existing_avail: BTreeSet<(Hash32, u32, u32)> = self
            .data
            .available_secrets
            .iter()
            .map(|s| (s.fed_id, s.tree_id, s.counter))
            .collect();
        let in_flight: BTreeSet<(Hash32, u32, u32)> = self
            .data
            .pending_receives
            .values()
            .map(|p| (p.fed_id, p.out_tree_id, p.counter))
            .collect();

        let mut added = 0usize;
        for sec in bundle.secrets {
            let tuple = (sec.fed_id, sec.tree_id, sec.counter);
            if existing_avail.contains(&tuple) || in_flight.contains(&tuple) {
                continue;
            }
            let rkey = WalletData::reserved_receive_key(&sec.fed_id, sec.tree_id);
            if self
                .data
                .consumed_counters
                .get(&rkey)
                .is_some_and(|v| v.contains(&sec.counter))
            {
                continue;
            }
            let current_for_tree = self
                .data
                .available_secrets
                .iter()
                .filter(|s| s.fed_id == sec.fed_id && s.tree_id == sec.tree_id)
                .count();
            if current_for_tree >= MAX_PREPARED_RECEIVE_SECRETS {
                continue;
            }
            existing_avail.insert(tuple);
            self.data.available_secrets.push(sec);
            added += 1;
        }
        self.data
            .available_secrets
            .sort_by_key(|s| (s.fed_id, s.tree_id, s.counter));

        self.save()?;
        Ok(added)
    }

    /// Return the number of unused prepared receive secrets currently available for `fed_id`
    /// (on `tree_id` if specified, or the pinned snapshot's `active_tree_id` if `None`).
    pub fn available_secret_count(&self, fed_id: &Hash32, tree_id: Option<u32>) -> usize {
        let target_tree = match tree_id {
            Some(tid) => tid,
            None => match self.data.federations.get(&hex::encode(fed_id)) {
                Some(snap) => snap.info.trees.active_tree_id,
                None => return 0,
            },
        };
        self.data
            .available_secrets
            .iter()
            .filter(|s| s.fed_id == *fed_id && s.tree_id == target_tree)
            .count()
    }

    /// Return all unacknowledged [`PreparedReceiveReceipt`]s waiting to be imported into the full
    /// wallet via `Wallet::import_prepared_receive`.
    pub fn pending_receipts(&self) -> Vec<PreparedReceiveReceipt> {
        self.data.pending_receipts.values().cloned().collect()
    }

    /// Return the sorted WAL keys (`"{fed_id_hex}:{in_tree_id}:{nf0_hex}"`) of all in-flight
    /// pre-swap receives currently persisted in `pending_receives`.
    pub fn pending_receive_keys(&self) -> Vec<String> {
        self.data.pending_receives.keys().cloned().collect()
    }

    /// Acknowledge that the listed receipt IDs have been verified and imported into the full
    /// wallet, removing them from [`Self::pending_receipts`] while preserving consumed-counter
    /// and replay-idempotency history.
    pub fn acknowledge_imported(&mut self, receipt_ids: &[String]) -> WalletResult<usize> {
        let mut removed = 0usize;
        for id in receipt_ids {
            if self.data.pending_receipts.remove(id).is_some() {
                removed += 1;
            }
        }
        if removed > 0 {
            self.save()?;
        }
        Ok(removed)
    }

    /// Explicitly abandon a persisted pre-swap WAL entry (`pending_receives[pending_key]`),
    /// removing it while keeping `(fed_id, out_tree_id, counter)` permanently in
    /// `consumed_counters` (NEVER returning the counter to `available_secrets`).
    ///
    /// - Returns `Ok(false)` if `pending_key` is not present in `pending_receives`.
    /// - When `force == false`, verifies via padded §8.5 `/v1/restore` (across `>= N - M + 1`
    ///   guardians, unioned) that our prepared output note did NOT commit on-chain, AND via
    ///   quorum padded `/v1/checkstate` that no input nullifier is `Pending` and at least one
    ///   input nullifier is quorum-confirmed `Spent | Pruned` (refusing if our output committed,
    ///   any input is `Pending`/indeterminate, or all inputs are still `Unspent`).
    /// - When `force == true`, removes the WAL entry immediately while still retaining
    ///   `(fed_id, out_tree_id, counter)` in `consumed_counters`.
    pub async fn abandon_pending(&mut self, pending_key: &str, force: bool) -> WalletResult<bool> {
        let Some(wal) = self.data.pending_receives.get(pending_key).cloned() else {
            return Ok(false);
        };

        if !force {
            if wal.input_nullifiers.is_empty() {
                return Err(WalletError::InvalidArgument(format!(
                    "cannot safely verify pending receive {pending_key}: empty input_nullifiers (pass force = true to override)"
                )));
            }
            let fed_key = hex::encode(wal.fed_id);
            let info = self
                .data
                .federations
                .get(&fed_key)
                .ok_or_else(|| WalletError::UnknownFederation(fed_key.clone()))?
                .info
                .clone();
            let client = self.client_for(&wal.fed_id)?;

            // 1. Verify via padded §8.5 `/v1/restore` that our output note did NOT commit.
            let matching_leaves =
                find_committed_output_leaves_via_restore(&client, &info, &wal).await?;
            if !matching_leaves.is_empty() {
                return Err(WalletError::InvalidArgument(format!(
                    "cannot abandon pending prepared receive {pending_key}: prepared output note already committed on-chain; run recover_pending() instead (or pass force = true to override)"
                )));
            }

            // 2. Verify via quorum padded §8.5 `/v1/checkstate` that no input is Pending and
            //    at least one input is quorum-confirmed Spent | Pruned (not still Unspent).
            let states = checkstate_quorum_agreed_for_client(
                &client,
                info.custody.threshold as usize,
                wal.in_tree_id,
                &wal.input_nullifiers,
            )
            .await?;
            if states
                .iter()
                .any(|st| matches!(st, Some(NullifierState::Pending)))
            {
                return Err(WalletError::InvalidArgument(format!(
                    "cannot abandon pending prepared receive {pending_key}: input nullifier is still PENDING on-chain (pass force = true to override)"
                )));
            }
            let any_spent_or_pruned = states
                .iter()
                .any(|st| matches!(st, Some(NullifierState::Spent | NullifierState::Pruned)));
            if !any_spent_or_pruned {
                if states.iter().any(|st| st.is_none()) {
                    return Err(WalletError::InvalidResponse(format!(
                        "cannot abandon pending prepared receive {pending_key}: /v1/checkstate failed to reach >= M distinct guardian quorum agreement (pass force = true to override)"
                    )));
                }
                return Err(WalletError::InvalidArgument(format!(
                    "cannot abandon pending prepared receive {pending_key}: incoming token inputs are still UNSPENT on-chain; run recover_pending() to claim (or pass force = true to override)"
                )));
            }
        }

        self.data.pending_receives.remove(pending_key);
        self.data
            .record_consumed_counter(&wal.fed_id, wal.out_tree_id, wal.counter);
        self.save()?;
        Ok(true)
    }

    /// Execute seedless mandatory swap-on-receipt for an incoming **plain bearer** `scashA...`
    /// token using a single-use prepared receive secret.
    ///
    /// Enforces all SIP-0002 §3.6 invariants:
    /// 1. Plain bearer inputs only — rejects P2PK / HTLC locked tokens with
    ///    [`WalletError::UnlockRequired`] (`LockedToken`).
    /// 2. Pinned federation trust snapshot (C8) — rejects unknown federations, never trusts
    ///    unpinned `token.gateway_url`, enforces quorum `/v1/info`, M-of-N ML-DSA-65 root
    ///    attestations, monotonic epoch floors, and per-federation soft balance caps.
    /// 3. Active tree check — rejects tree rotation (`UnlockRequired::TreeRotated`) or empty pool
    ///    (`UnlockRequired::PoolExhausted`) without consuming any secret.
    /// 4. Single-use consumption + pre-swap WAL persisted & `fsync`ed BEFORE proving or calling
    ///    `POST /v1/swap`, guaranteeing crash/HTTP-drop idempotency.
    pub async fn receive(&mut self, token_str: &str) -> WalletResult<PreparedReceiveReceipt> {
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

        // Invariant 1: Plain bearer notes ONLY. Reject P2PK / BLAKE3 HTLC / SHA-256 HTLC locks.
        for cn in &token.notes {
            if let Some(raw) = &cn.lock_desc {
                let kind = match LockDescriptor::from_bytes(raw) {
                    Ok(LockDescriptor::P2pk(_)) => "P2PK (0x01)",
                    Ok(LockDescriptor::Htlc(_)) => "BLAKE3 HTLC (0x02)",
                    Ok(LockDescriptor::HtlcSha256(_)) => "SHA-256 HTLC (0x03)",
                    Err(_) => "locked",
                };
                return Err(WalletError::UnlockRequired {
                    reason: UnlockRequiredReason::LockedToken,
                    detail: format!(
                        "{kind} tokens cannot be claimed without unlocking the wallet seed"
                    ),
                });
            }
        }

        // Invariant 2 (C8): Pinned federation trust snapshot ONLY — NEVER auto-join `token.gateway_url`!
        let fed_id = token.fed_id;
        let fed_key = hex::encode(fed_id);
        if !self.data.federations.contains_key(&fed_key) {
            return Err(WalletError::UnknownFederation(fed_key));
        }

        let in_tree_id = token.notes[0].tree_id;
        if token.notes.iter().any(|n| n.tree_id != in_tree_id) {
            return Err(WalletError::InvalidArgument(
                "all notes in a single swap-on-receipt token must share one tree_id".into(),
            ));
        }

        let mut pre_nullifiers = Vec::with_capacity(token.notes.len());
        for cn in &token.notes {
            let note_id = compute_note_id(&cn.secret);
            let cm =
                compute_commitment(&fed_id, in_tree_id, cn.amount, &BEARER_LOCK_HASH, &note_id)?;
            pre_nullifiers.push(compute_nullifier(&fed_id, in_tree_id, &cm, &cn.secret));
        }
        let pending_rx_key = format!("{fed_key}:{in_tree_id}:{}", hex::encode(pre_nullifiers[0]));
        let completed_rx_key = compute_completed_receive_key(&fed_id, in_tree_id, &pre_nullifiers);

        // Fast-path idempotent replay check (zero network/prover/secret burn).
        if !self.data.pending_receives.contains_key(&pending_rx_key) {
            if let Some(done) = self.data.completed_receives.get(&completed_rx_key) {
                return Ok(done.receipt.clone());
            }
        }

        // Sync federation via pinned guardian URLs (quorum /v1/info + M-of-N ML-DSA-65 root +
        // prefetched 1,024-leaf privacy subtree buckets in 1 WAN RTT).
        let cached_info = self.data.federations[&fed_key].info.clone();
        let client = self.client_for(&fed_id)?;
        let (mut info, synced_root, prefetched_subtrees) = if cached_info.epoch_id > 0 {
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
                fetch_quorum_verified_info_for_network(self.data.network, &client, Some(&fed_id)),
                fetch_attested_latest_root_with_client(&client, &cached_info),
                subtree_fut,
            );
            let info = info_res?;
            let root_resp = if info.trees.active_tree_id == cached_info.trees.active_tree_id {
                let spec_root = spec_root_res?;
                reverify_root_if_guardians_changed(&info, &cached_info, spec_root)?
            } else {
                fetch_attested_latest_root_with_client(&client, &info).await?
            };
            (info, root_resp, Some(prefetched))
        } else {
            let info =
                fetch_quorum_verified_info_for_network(self.data.network, &client, Some(&fed_id))
                    .await?;
            let root_resp = fetch_attested_latest_root_with_client(&client, &info).await?;
            (info, root_resp, None)
        };

        // Enforce monotonic attested epoch floor on pinned snapshot.
        {
            let snap = self.data.federations.get_mut(&fed_key).expect("checked");
            if synced_root.epoch_id < snap.last_attested_epoch_id
                || synced_root.epoch_timestamp < snap.last_attested_epoch_timestamp
            {
                return Err(WalletError::InvalidAttestation(format!(
                    "attested root regression: got (epoch_id={}, ts={}) < persisted (epoch_id={}, ts={})",
                    synced_root.epoch_id,
                    synced_root.epoch_timestamp,
                    snap.last_attested_epoch_id,
                    snap.last_attested_epoch_timestamp
                )));
            }
            info.epoch_id = synced_root.epoch_id;
            info.epoch_timestamp = synced_root.epoch_timestamp;
            snap.last_attested_epoch_id = synced_root.epoch_id;
            snap.last_attested_epoch_timestamp = synced_root.epoch_timestamp;
            snap.info = info.clone();
        }
        self.save()?;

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

        let existing_wal = self.data.pending_receives.get(&pending_rx_key).cloned();

        // Enforce soft balance cap across pinned balance + unimported receipts + new receive.
        if existing_wal.is_none() {
            let snap = &self.data.federations[&fed_key];
            let unimported_grains: u64 = self
                .data
                .pending_receipts
                .values()
                .filter(|r| r.note.fed_id == fed_id)
                .fold(0u64, |acc, r| acc.saturating_add(r.note.amount));
            let effective_current = snap
                .current_unspent_grains
                .saturating_add(unimported_grains);
            if effective_current.saturating_add(out_amount) > snap.soft_balance_cap_grains {
                return Err(WalletError::SoftBalanceCapExceeded {
                    fed_id: fed_key,
                    current_grains: effective_current,
                    incoming_grains: out_amount,
                    cap_grains: snap.soft_balance_cap_grains,
                });
            }

            // Invariant 3: Verify an unused prepared secret exists for `(fed_id, active_tree_id)`
            // BEFORE fetching subtrees or burning any secret!
            let active_tree_id = info.trees.active_tree_id;
            let has_active_secret = self
                .data
                .available_secrets
                .iter()
                .any(|s| s.fed_id == fed_id && s.tree_id == active_tree_id);
            if !has_active_secret {
                let has_other_tree_secret = self
                    .data
                    .available_secrets
                    .iter()
                    .any(|s| s.fed_id == fed_id && s.tree_id != active_tree_id);
                if has_other_tree_secret {
                    return Err(WalletError::UnlockRequired {
                        reason: UnlockRequiredReason::TreeRotated,
                        detail: format!(
                            "federation {fed_key} rotated active_tree_id to {active_tree_id}; unlock wallet to prepare receive secrets for the new tree"
                        ),
                    });
                }
                return Err(WalletError::UnlockRequired {
                    reason: UnlockRequiredReason::PoolExhausted,
                    detail: format!(
                        "no unused prepared receive secrets remain for federation {fed_key} tree {active_tree_id}; unlock wallet to refill"
                    ),
                });
            }

            // Pre-check padded quorum `/v1/checkstate` on incoming nullifiers BEFORE popping a
            // prepared secret or persisting a pre-swap WAL entry, so already-spent, pending, or
            // pruned incoming tokens fail immediately without burning a pool slot. (Intentionally
            // skipped when `existing_wal.is_some()`, because an interrupted swap may have already
            // committed on the federation before HTTP response delivery.)
            let pre_states = checkstate_quorum_agreed_for_client(
                &client,
                info.custody.threshold as usize,
                in_tree_id,
                &pre_nullifiers,
            )
            .await?;
            for state in pre_states {
                match state {
                    Some(NullifierState::Unspent) => {}
                    Some(NullifierState::Spent) => {
                        return Err(WalletError::Api {
                            status: 409,
                            code: 4002,
                            detail: "incoming token input nullifier is already SPENT (verified via quorum /v1/checkstate)"
                                .into(),
                        });
                    }
                    Some(NullifierState::Pending) => {
                        return Err(WalletError::Api {
                            status: 409,
                            code: 4003,
                            detail: "incoming token input nullifier is PENDING in an active melt (verified via quorum /v1/checkstate)"
                                .into(),
                        });
                    }
                    Some(NullifierState::Pruned) => {
                        return Err(WalletError::Api {
                            status: 410,
                            code: 4010,
                            detail:
                                "incoming token tree is PRUNED (verified via quorum /v1/checkstate)"
                                    .into(),
                        });
                    }
                    None => {
                        return Err(WalletError::InvalidResponse(
                            "pre-receive /v1/checkstate failed to reach >= M distinct guardian quorum agreement"
                                .into(),
                        ));
                    }
                }
            }
        }

        // Fetch & verify 1,024-leaf privacy subtree bucket(s) for inputs against attested root.
        let input_specs: Vec<InputNoteSpec> = token
            .notes
            .iter()
            .map(|cn| InputNoteSpec {
                leaf_index: cn.leaf_index,
                amount: cn.amount,
                secret: cn.secret,
                lock_hash: BEARER_LOCK_HASH,
            })
            .collect();
        let (input_witnesses, nullifiers, in_lock_hashes, anchor_root) = {
            let snap = self.data.federations.get_mut(&fed_key).expect("checked");
            prepare_input_witnesses_for_fed(
                &client,
                &info,
                &mut snap.cached_subtrees,
                &fed_id,
                in_tree_id,
                &input_specs,
                Some(&synced_root),
                prefetched_subtrees.as_ref(),
            )
            .await?
        };

        // Invariant 4: Single-use consumption + pre-swap WAL persisted (`fsync`ed) BEFORE proving
        // or calling `POST /v1/swap`.
        let wal = if let Some(prev) = existing_wal {
            prev
        } else {
            let active_tree_id = info.trees.active_tree_id;
            let pos = self
                .data
                .available_secrets
                .iter()
                .position(|s| s.fed_id == fed_id && s.tree_id == active_tree_id)
                .ok_or_else(|| WalletError::UnlockRequired {
                    reason: UnlockRequiredReason::PoolExhausted,
                    detail: format!(
                        "no unused prepared receive secrets remain for federation {fed_key} tree {active_tree_id}"
                    ),
                })?;
            let chosen = self.data.available_secrets.remove(pos);
            self.data
                .record_consumed_counter(&fed_id, active_tree_id, chosen.counter);

            let request_id = derive_receive_request_id_from_secret(&chosen.secret, &nullifiers[0]);
            let derived = derive_output_from_secret(
                chosen.secret.clone(),
                &fed_id,
                active_tree_id,
                out_amount,
            )?;
            let recovery_hints = vec![derived.recovery_hint];
            let bind_digest = compute_swap_bind_digest(&request_id, &recovery_hints);
            let wal_rec = PendingPreparedReceiveRecord {
                fed_id,
                in_tree_id,
                out_tree_id: active_tree_id,
                counter: chosen.counter,
                secret: chosen.secret.clone(),
                request_id,
                token_str: token_str.to_string(),
                fee_grains: swap_fee,
                out_amount,
                input_nullifiers: nullifiers.clone(),
                out_commitments: vec![derived.commitment],
                bind_digest,
                recovery_hints,
            };
            self.data
                .pending_receives
                .insert(pending_rx_key.clone(), wal_rec.clone());
            self.save()?;
            wal_rec
        };

        let rx_note_id = compute_note_id(&wal.secret);
        let rx_cm = wal.out_commitments[0];
        let swap_req = prove_and_build_swap(
            fed_id,
            wal.request_id.clone(),
            in_tree_id,
            wal.out_tree_id,
            anchor_root,
            nullifiers.clone(),
            wal.out_commitments.clone(),
            in_lock_hashes,
            wal.fee_grains,
            wal.bind_digest,
            input_witnesses,
            vec![OutputNoteWitness {
                out_note_id: rx_note_id,
                out_amount: wal.out_amount,
                out_lock_hash: BEARER_LOCK_HASH,
            }],
            Vec::new(),
            wal.recovery_hints.clone(),
        )
        .await?;

        let (swap_resp, swap_guardian) = match client.swap_with_guardian(&swap_req).await {
            Ok(v) => v,
            Err(err) if is_tree_rotation_rejection(&err) => {
                // Swap did NOT commit before rotation; remove WAL entry (counter remains in
                // `consumed_counters` so it is never reused) and instruct caller to unlock.
                self.data.pending_receives.remove(&pending_rx_key);
                self.save()?;
                return Err(WalletError::UnlockRequired {
                    reason: UnlockRequiredReason::TreeRotated,
                    detail: format!(
                        "federation {fed_key} rotated active_tree_id during swap; unlock wallet to prepare receive secrets for the new tree"
                    ),
                });
            }
            Err(err) => return Err(err),
        };

        let swap_known_root =
            verify_swap_response_and_root(&info, &swap_resp, 1, &wal.request_id, wal.out_tree_id)?;
        let new_leaf_index = *swap_resp.leaf_indices.first().ok_or_else(|| {
            WalletError::InvalidResponse("swap response missing leaf_index".into())
        })?;

        let (rx_path, rx_root, _, rx_root_resp) = {
            let snap = self.data.federations.get_mut(&fed_key).expect("checked");
            fetch_verified_subtree_path_for_fed(
                &client,
                &info,
                &mut snap.cached_subtrees,
                wal.out_tree_id,
                new_leaf_index,
                &rx_cm,
                Some(swap_guardian),
                swap_known_root.as_ref(),
            )
            .await?
        };

        self.finalize_received_note(
            &pending_rx_key,
            wal,
            new_leaf_index,
            swap_resp,
            rx_path,
            rx_root,
            rx_root_resp,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_received_note(
        &mut self,
        pending_rx_key: &str,
        wal: PendingPreparedReceiveRecord,
        new_leaf_index: u32,
        swap_resp: SwapResponse,
        rx_path: MerklePath,
        rx_root: Hash32,
        rx_root_resp: VerifiedMerkleRoot,
    ) -> WalletResult<PreparedReceiveReceipt> {
        let fed_id = wal.fed_id;
        let fed_key = hex::encode(fed_id);
        let in_tree_id = wal.in_tree_id;
        let completed_rx_key =
            compute_completed_receive_key(&fed_id, in_tree_id, &wal.input_nullifiers);

        let (updated_epoch_id, updated_epoch_ts) = {
            let snap = self.data.federations.get_mut(&fed_key).expect("checked");
            snap.last_attested_epoch_id = snap
                .last_attested_epoch_id
                .max(rx_root_resp.epoch_id)
                .max(swap_resp.epoch_id);
            snap.last_attested_epoch_timestamp = snap
                .last_attested_epoch_timestamp
                .max(rx_root_resp.epoch_timestamp)
                .max(swap_resp.epoch_timestamp);
            (
                snap.last_attested_epoch_id,
                snap.last_attested_epoch_timestamp,
            )
        };

        let receipt_id = self.data.allocate_local_id("prx");
        let note_id_local = self.data.allocate_local_id("pnote");
        let note = WalletNote {
            id: note_id_local,
            fed_id,
            tree_id: wal.out_tree_id,
            leaf_index: new_leaf_index,
            amount: wal.out_amount,
            lock_hash: BEARER_LOCK_HASH,
            lock_desc: None,
            secret: *wal.secret,
            hd_counter: Some(wal.counter),
            state: WalletNoteState::Unspent,
            cached_path: Some(rx_path),
            cached_anchor_root: Some(rx_root),
        };
        let receipt = PreparedReceiveReceipt {
            id: receipt_id.clone(),
            note,
            swap_response: swap_resp,
            counter: wal.counter,
            in_tree_id,
            input_nullifiers: wal.input_nullifiers,
            updated_attested_epoch_id: updated_epoch_id,
            updated_attested_epoch_timestamp: updated_epoch_ts,
            attested_root: Some(rx_root_resp.into_inner()),
        };

        self.data.pending_receives.remove(pending_rx_key);
        self.data
            .record_consumed_counter(&fed_id, wal.out_tree_id, wal.counter);
        self.data
            .pending_receipts
            .insert(receipt_id, receipt.clone());
        let recorded_seq = self.data.next_local_seq;
        self.data.next_local_seq = self.data.next_local_seq.saturating_add(1);
        self.data.completed_receives.insert(
            completed_rx_key,
            CompletedPreparedReceiveRecord {
                receipt: receipt.clone(),
                recorded_seq,
            },
        );
        evict_oldest_if_over(
            &mut self.data.completed_receives,
            MAX_COMPLETED_PREPARED_RECEIVES,
            |v| v.recorded_seq,
        );
        self.save()?;
        Ok(receipt)
    }

    /// Reconcile a `409 Conflict` / `410 Gone` rejection while retrying a pre-swap WAL entry:
    /// 1. Query padded §8.5 `/v1/restore` (across `>= N - M + 1` guardians, unioned) for
    ///    `derive_hint_tag(&wal.secret)` and verify any decrypted hint matches
    ///    `(wal.out_amount, BEARER_LOCK_HASH)`. If found, reconstruct and verify its Merkle path
    ///    via 1,024-leaf subtree sync and complete the [`PreparedReceiveReceipt`] cleanly.
    /// 2. If our output note did NOT commit AND quorum padded `/v1/checkstate` confirms no input
    ///    is `Pending` and at least one input is `Spent | Pruned`, remove the dead WAL entry
    ///    while retaining `(fed_id, out_tree_id, counter)` permanently in `consumed_counters`.
    /// 3. On any network/attestation error or non-terminal state, preserve the WAL unchanged.
    async fn reconcile_conflicted_pending_receive(
        &mut self,
        pending_key: &str,
        wal: PendingPreparedReceiveRecord,
        original_err: WalletError,
    ) -> WalletResult<Option<PreparedReceiveReceipt>> {
        let fed_id = wal.fed_id;
        let fed_key = hex::encode(fed_id);
        let info = self
            .data
            .federations
            .get(&fed_key)
            .ok_or_else(|| WalletError::UnknownFederation(fed_key.clone()))?
            .info
            .clone();
        let client = self.client_for(&fed_id)?;

        // 1. Check whether OUR prepared output note committed on-chain via padded `/v1/restore`.
        let matching_leaves =
            find_committed_output_leaves_via_restore(&client, &info, &wal).await?;
        if !matching_leaves.is_empty() {
            let rx_note_id = compute_note_id(&wal.secret);
            let rx_cm = compute_commitment(
                &fed_id,
                wal.out_tree_id,
                wal.out_amount,
                &BEARER_LOCK_HASH,
                &rx_note_id,
            )?;
            let mut last_subtree_err: Option<WalletError> = None;
            for leaf_index in matching_leaves {
                let res = {
                    let snap = self.data.federations.get_mut(&fed_key).expect("checked");
                    fetch_verified_subtree_path_for_fed(
                        &client,
                        &info,
                        &mut snap.cached_subtrees,
                        wal.out_tree_id,
                        leaf_index,
                        &rx_cm,
                        None,
                        None,
                    )
                    .await
                };
                match res {
                    Ok((rx_path, rx_root, _, rx_root_resp)) => {
                        let swap_resp = SwapResponse {
                            request_id: wal.request_id.clone(),
                            out_tree_id: wal.out_tree_id,
                            leaf_indices: vec![leaf_index],
                            new_root: rx_root_resp.anchor_root,
                            epoch_id: rx_root_resp.epoch_id,
                            epoch_timestamp: rx_root_resp.epoch_timestamp,
                            guardian_sigs: rx_root_resp.guardian_sigs.clone(),
                        };
                        let receipt = self.finalize_received_note(
                            pending_key,
                            wal,
                            leaf_index,
                            swap_resp,
                            rx_path,
                            rx_root,
                            rx_root_resp,
                        )?;
                        return Ok(Some(receipt));
                    }
                    Err(err @ WalletError::InvalidSubtree(_)) => {
                        last_subtree_err = Some(err);
                    }
                    Err(err) => return Err(err),
                }
            }
            return Err(last_subtree_err.unwrap_or_else(|| {
                WalletError::InvalidSubtree(
                    "restored prepared output hint could not be verified in Merkle subtree".into(),
                )
            }));
        }

        // 2. Our output note did NOT commit. Confirm via quorum padded `/v1/checkstate` that no
        //    input is Pending and at least one input nullifier is Spent | Pruned.
        if wal.input_nullifiers.is_empty() {
            return Err(original_err);
        }
        let states = checkstate_quorum_agreed_for_client(
            &client,
            info.custody.threshold as usize,
            wal.in_tree_id,
            &wal.input_nullifiers,
        )
        .await?;
        let any_pending = states
            .iter()
            .any(|st| matches!(st, Some(NullifierState::Pending)));
        let any_spent_or_pruned = states
            .iter()
            .any(|st| matches!(st, Some(NullifierState::Spent | NullifierState::Pruned)));

        if !any_pending && any_spent_or_pruned {
            self.data.pending_receives.remove(pending_key);
            self.data
                .record_consumed_counter(&fed_id, wal.out_tree_id, wal.counter);
            self.save()?;
            return Ok(None);
        }

        Err(original_err)
    }

    /// Resume all interrupted pre-swap WAL entries persisted on disk, retrying bit-for-bit
    /// idempotently without consuming any additional prepared receive secrets.
    ///
    /// On an already-spent/pruned (`409` / `410`) rejection, checks padded §8.5 `/v1/restore`
    /// first to recover our prepared output note if it committed (e.g., after server idempotency
    /// cache eviction), and otherwise removes the dead WAL entry once quorum `/v1/checkstate`
    /// confirms an input nullifier is `Spent | Pruned` (always keeping its counter permanently in
    /// `consumed_counters`).
    pub async fn recover_pending(&mut self) -> WalletResult<PreparedReceiveRecoverySummary> {
        let pending_tokens: Vec<(String, String)> = self
            .data
            .pending_receives
            .iter()
            .map(|(k, v)| (k.clone(), v.token_str.clone()))
            .collect();
        let mut summary = PreparedReceiveRecoverySummary::default();
        for (key, token_str) in pending_tokens {
            match self.receive(&token_str).await {
                Ok(receipt) => summary.recovered_receipts.push(receipt),
                Err(
                    err @ WalletError::Api {
                        status: 409 | 410, ..
                    },
                ) => {
                    let Some(wal) = self.data.pending_receives.get(&key).cloned() else {
                        summary.errors.push(format!("{key}: {err}"));
                        continue;
                    };
                    match self
                        .reconcile_conflicted_pending_receive(&key, wal, err)
                        .await
                    {
                        Ok(Some(receipt)) => summary.recovered_receipts.push(receipt),
                        Ok(None) => summary.abandoned_keys.push(key),
                        Err(e2) => summary.errors.push(format!("{key}: {e2}")),
                    }
                }
                Err(e) => summary.errors.push(format!("{key}: {e}")),
            }
        }
        Ok(summary)
    }
}

async fn find_committed_output_leaves_via_restore(
    client: &FederationClient,
    info: &FederationInfo,
    wal: &PendingPreparedReceiveRecord,
) -> WalletResult<Vec<u32>> {
    let expected_tag = derive_hint_tag(&wal.secret);
    let union_hints = restore_hints_union_for_client(client, info, &[expected_tag]).await?;
    let mut leaves = BTreeSet::new();
    for entry in union_hints {
        if entry.tree_id != wal.out_tree_id || entry.tag != expected_tag {
            continue;
        }
        if let Ok(pt) = decrypt_recovery_hint(&wal.secret, &entry.ciphertext) {
            if pt.amount == wal.out_amount && pt.lock_hash == BEARER_LOCK_HASH {
                leaves.insert(entry.leaf_index);
            }
        }
    }
    Ok(leaves.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::traits::KeyGen;
    use scruple_cash_core::{
        compute_federation_id, generate_keypair_from_seed, CustodyConfig, CustodyMode,
        FederationStatus, FeePolicy, GuardianDescriptor, HtlcLock, HtlcSha256Lock, L1Policy,
        MintLimits, P2pkLock, TreesInfo, PK_LEN, TOKEN_VERSION_V1,
    };

    fn sample_fed_info(network: Network, active_tree_id: u32) -> FederationInfo {
        let (cold_pk, _) = generate_keypair_from_seed([0x10; 32]);
        let (hot_pk, _) = generate_keypair_from_seed([0x20; 32]);
        let (mldsa_pk, _) = fips204::ml_dsa_65::KG::keygen_from_seed(&[0x33u8; 32]);
        let guardian = GuardianDescriptor {
            guardian_id: 0,
            name: "g0".into(),
            url: "http://127.0.0.1:3338".into(),
            mldsa65_pk: fips204::traits::SerDes::into_bytes(mldsa_pk).to_vec(),
            cold_master_pk: cold_pk,
            hot_master_pk: hot_pk,
        };
        let fed_id =
            compute_federation_id(1, 1, SUITE_PQ_STARK_BLAKE3, std::slice::from_ref(&guardian))
                .unwrap();
        FederationInfo {
            federation_id: fed_id,
            network,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            status: FederationStatus::Active,
            migration_target_fed_id: None,
            migration_deadline_unix: None,
            custody: CustodyConfig {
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
            trees: TreesInfo {
                active_tree_id,
                retired_trees: Vec::new(),
            },
            fees: FeePolicy {
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 5_000,
            },
            limits: MintLimits {
                min_mint_grains: 5_000,
                max_mint_grains: 1_000_000_000,
                min_melt_grains: 5_000,
                max_melt_grains: 1_000_000_000,
                max_stark_proof_bytes: 65_536,
                max_total_deposits_grains: None,
            },
            l1_policy: L1Policy {
                standard_confirmations: 6,
                fast_confirmations: None,
                fast_mint_max_grains: 0,
                melt_batch_interval_secs: 60,
                melt_timeout_secs: 3600,
                late_deposit_monitor_secs: 86_400,
            },
            epoch_id: 5,
            epoch_timestamp: 1_700_000_000,
            bft_epoch_seq: Some(1),
            supported_lock_tags: vec![1, 2, 3],
            htlc_preimage_disclosure: false,
        }
    }

    #[tokio::test]
    async fn prepared_store_lock_redaction_dedup_and_offline_guards() {
        let dir = tempfile::tempdir().unwrap();
        let info = sample_fed_info(Network::Devnet, 0);
        let fed_id = info.federation_id;
        let secret_bytes = [0x42u8; 32];
        let secret_hex = hex::encode(secret_bytes);

        let secret = PreparedReceiveSecret {
            fed_id,
            tree_id: 0,
            counter: 0,
            secret: Zeroizing::new(secret_bytes),
        };
        assert!(!format!("{secret:?}").contains(&secret_hex));
        assert!(format!("{secret:?}").contains("<redacted>"));

        let bundle = PreparedReceiveBundle {
            version: 1,
            network: Network::Devnet,
            federation: PreparedFederationSnapshot {
                info: info.clone(),
                guardian_urls: vec!["http://127.0.0.1:9".into()],
                last_attested_epoch_id: 5,
                last_attested_epoch_timestamp: 1_700_000_000,
                soft_balance_cap_grains: 500_000,
                current_unspent_grains: 0,
                cached_subtrees: BTreeMap::new(),
            },
            secrets: vec![secret.clone()],
        };
        assert!(!format!("{bundle:?}").contains(&secret_hex));

        let mut store = PreparedReceiveStore::open_or_create(
            dir.path(),
            Network::Devnet,
            Some("prep-pass".into()),
        )
        .unwrap();

        // Exclusive lock prevents a second concurrent PreparedReceiveStore on the same dir.
        assert!(matches!(
            PreparedReceiveStore::open_or_create(
                dir.path(),
                Network::Devnet,
                Some("prep-pass".into()),
            ),
            Err(WalletError::WalletInUse(_))
        ));

        // Dedup on repeated store_bundle calls.
        assert_eq!(store.store_bundle(bundle.clone()).unwrap(), 1);
        assert_eq!(store.store_bundle(bundle).unwrap(), 0);
        assert_eq!(store.available_secret_count(&fed_id, None), 1);

        // Reject P2PK (0x01), BLAKE3 HTLC (0x02), and SHA-256 HTLC (0x03) tokens cleanly with
        // UnlockRequired(LockedToken) without touching network or burning any secret!
        for lock_desc in [
            LockDescriptor::P2pk(P2pkLock {
                receiver_pk: [0x11; PK_LEN],
                locktime: 0,
                refund_pk: [0u8; PK_LEN],
            })
            .to_bytes(),
            LockDescriptor::Htlc(HtlcLock {
                htlc_digest: [0x22; 32],
                receiver_pk: [0x11; PK_LEN],
                locktime: 1_800_000_000,
                refund_pk: [0x33; PK_LEN],
            })
            .to_bytes(),
            LockDescriptor::HtlcSha256(HtlcSha256Lock {
                htlc_digest: [0x44; 32],
                receiver_pk: [0x11; PK_LEN],
                locktime: 1_800_000_000,
                refund_pk: [0x33; PK_LEN],
            })
            .to_bytes(),
        ] {
            let tok = TokenV1 {
                version: TOKEN_VERSION_V1,
                suite_id: SUITE_PQ_STARK_BLAKE3,
                fed_id,
                gateway_url: "https://untrusted.example.com".into(),
                memo: String::new(),
                notes: vec![scruple_cash_core::CompactNote {
                    tree_id: 0,
                    leaf_index: 0,
                    amount: 10_000,
                    secret: [0x55; 32],
                    lock_desc: Some(lock_desc),
                }],
            }
            .encode_string()
            .unwrap();
            assert!(matches!(
                store.receive(&tok).await,
                Err(WalletError::UnlockRequired {
                    reason: UnlockRequiredReason::LockedToken,
                    ..
                })
            ));
        }

        // C8: Unknown federation is rejected offline without ever hitting `token.gateway_url`.
        let unknown_tok = TokenV1 {
            version: TOKEN_VERSION_V1,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            fed_id: [0x99; 32],
            gateway_url: "http://127.0.0.1:9".into(),
            memo: String::new(),
            notes: vec![scruple_cash_core::CompactNote {
                tree_id: 0,
                leaf_index: 0,
                amount: 10_000,
                secret: [0x55; 32],
                lock_desc: None,
            }],
        }
        .encode_string()
        .unwrap();
        assert!(matches!(
            store.receive(&unknown_tok).await,
            Err(WalletError::UnknownFederation(_))
        ));

        // Zero secrets were burned by rejected receives.
        assert_eq!(store.available_secret_count(&fed_id, None), 1);
        assert!(store.pending_receive_keys().is_empty());
        assert!(!store.abandon_pending("nonexistent", false).await.unwrap());
        assert!(!store.abandon_pending("nonexistent", true).await.unwrap());

        // Encrypted on disk: raw secret hex must not appear in `prepared_receive.json`.
        let raw_disk =
            std::fs::read_to_string(dir.path().join(PREPARED_RECEIVE_STATE_FILE)).unwrap();
        assert!(!raw_disk.contains(&secret_hex));
        drop(store);

        // Wrong passphrase & wrong network rejected on reopen.
        assert!(matches!(
            PreparedReceiveStore::open_or_create(dir.path(), Network::Devnet, Some("wrong".into())),
            Err(WalletError::Crypto(_))
        ));
        assert!(matches!(
            PreparedReceiveStore::open_or_create(
                dir.path(),
                Network::Mainnet,
                Some("prep-pass".into())
            ),
            Err(WalletError::NetworkMismatch { .. })
        ));
    }
}
