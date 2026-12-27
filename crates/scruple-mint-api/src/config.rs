//! Persistent federation initialization and daemon bootstrap helpers for `scruple-mint`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use scruple_cash_core::{
    compute_federation_id, derive_multisig_pubkey, validate_federation_quorum,
    validate_guardian_descriptors, CustodyMode, FeePolicy, GuardianDescriptor, Hash32, L1Policy,
    MintLimits, Network, PK_LEN, SUITE_PQ_STARK_BLAKE3,
};
use scruple_mint_fed::{
    build_single_guardian_setup, generate_local_guardian_keys, transpose_pubkey_batches, FedError,
    FedResult, FedStorage, FedStorageProbe, FederationConfig, FederationEngine, GuardianBftKeypair,
    GuardianPublicBundle, GuardianQuorum, HotSignerPolicy, LocalGuardianSecretFile,
    ScrupleCashZkVerifier, ScrupleL1Rpc, VaultKeyManager, COLD_VAULT_ACCOUNT, HOT_POOL_ACCOUNT,
};

pub const FEDERATION_CONFIG_FILE: &str = "federation.json";
pub const GUARDIAN_KEYS_FILE: &str = "guardian_keys.json";
pub const LOCAL_GUARDIAN_KEY_FILE: &str = "local_guardian_key.json";
pub const STATE_DB_FILE: &str = "federation.redb";

/// Every file a data directory can hold, in single-host or distributed mode.
const FEDERATION_FILES: [&str; 4] = [
    FEDERATION_CONFIG_FILE,
    GUARDIAN_KEYS_FILE,
    LOCAL_GUARDIAN_KEY_FILE,
    STATE_DB_FILE,
];

/// Parameters for initializing a fresh federation data directory.
#[derive(Debug, Clone)]
pub struct InitFederationParams {
    pub network: Network,
    pub mode: CustodyMode,
    pub threshold: u8,
    pub guardians_total: u8,
    pub base_url: String,
    pub hot_pool_cap_grains: u64,
    pub hot_hourly_rate_limit_grains: u64,
    pub hot_daily_rate_limit_grains: u64,
    /// Optional override for `l1_policy.standard_confirmations` (defaults to network parameter).
    pub standard_confirmations: Option<u64>,
    /// Optional soft cap on total federation deposits / liabilities in grains (`None` = unlimited).
    pub max_total_deposits_grains: Option<u64>,
    pub cold_pool_size: u32,
    /// Whether to enable Lightning-compatible SHA-256 HTLC locks (tag `0x03`) in the newly
    /// generated `federation.json` (defaults to `true` on fresh `scruple-mint init-federation`).
    pub enable_sha256_htlc: bool,
    /// When `false`, refuse to overwrite an existing `federation.json` or `guardian_keys.json`.
    pub force: bool,
}

/// Public federation configuration persisted in `<data-dir>/federation.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationFileConfig {
    pub federation_id_hex: String,
    pub network: Network,
    pub suite_id: u8,
    pub custody_mode: CustodyMode,
    pub threshold: u8,
    pub guardians: Vec<GuardianDescriptor>,
    pub fees: FeePolicy,
    pub limits: MintLimits,
    pub l1_policy: L1Policy,
    pub hot_signer_policy: HotSignerPolicy,
    pub initial_epoch_timestamp: u64,
    /// Optional persisted tuning fields (M3; backward-compatible defaults for older JSON files).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mint_quote_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub melt_quote_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rbf_retry_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rbf_fee_step_grains: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_sunset_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tree_age_epochs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_clock_step_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_active_unpaid_mint_quotes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_active_unpaid_melt_quotes: Option<usize>,
    /// Operator rolling-upgrade safety flag for Lightning-compatible SHA-256 HTLC locks (`0x03`).
    /// Defaults to `false` for legacy `federation.json` files that omit this field so rolling
    /// binary upgrades continue advertising `[1, 2]` until all guardians are upgraded and opt in.
    /// Brand-new federations created via `init-federation` / `assemble-federation` explicitly
    /// write `true` unless `--disable-sha256-htlc` is passed.
    #[serde(default)]
    pub enable_sha256_htlc: bool,
    /// Pre-derived air-gapped Cold Reserve SQIsign pubkey batches (`index -> hex(pk83)[]`).
    pub cold_pubkey_batches: BTreeMap<u32, Vec<String>>,
    /// When `true`, this server runs in v0.2 distributed single-key BFT mode using
    /// `local_guardian_key.json` + `peer_urls` + `hot_pubkey_batches`.
    #[serde(default)]
    pub distributed: bool,
    /// Guardian peer-to-peer BFT URLs (`guardian_id -> peer_url`) for v0.2 distributed mode.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub peer_urls: BTreeMap<u8, String>,
    /// Pre-derived Hot Payout Pool SQIsign pubkey batches (`index -> hex(pk83)[]`) for v0.2
    /// distributed single-key mode (so each server derives `xsl2:` addresses with only 1 local Hot key).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hot_pubkey_batches: BTreeMap<u32, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredBftKey {
    pub guardian_id: u8,
    pub mldsa65_pk_hex: String,
    /// 32-byte deterministic ML-DSA-65 seed (or legacy raw secret key bytes).
    #[serde(alias = "mldsa65_sk_hex")]
    pub mldsa65_seed_hex: String,
}

/// Online guardian signing keys persisted in `<data-dir>/guardian_keys.json` (mode `0600`).
/// Cold Reserve private keys are NEVER written to online daemon storage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardianKeysFile {
    pub bft_keys: Vec<StoredBftKey>,
    pub hot_master_seeds_hex: Vec<String>,
}

/// Summary returned after `init_federation_dir`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitFederationOutput {
    pub federation_id: String,
    pub policy_fingerprint: String,
    pub network: Network,
    pub custody_mode: CustodyMode,
    pub threshold: u8,
    pub guardians_total: u8,
    pub cold_vault_address: String,
    pub hot_pool_address: String,
    pub data_dir: PathBuf,
    /// Air-gapped Cold Reserve master seeds (hex, 64 bytes each) printed ONCE on init so operators
    /// can back them up offline; never stored in `guardian_keys.json`.
    pub cold_master_seeds_once_hex: Vec<String>,
    /// Where `--force` moved the files it replaced, if there were any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_files_dir: Option<PathBuf>,
}

/// Parameters for `scruple-mint init-guardian` (v0.2 distributed single-key ceremony).
#[derive(Debug, Clone)]
pub struct InitGuardianParams {
    pub network: Network,
    pub guardian_id: u8,
    pub name: String,
    pub api_url: String,
    pub peer_url: String,
    pub cold_hd_count: u32,
    pub hot_hd_count: u32,
    pub force: bool,
}

/// Summary returned after `init_guardian_dir`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitGuardianOutput {
    pub guardian_id: u8,
    pub name: String,
    pub network: Network,
    pub api_url: String,
    pub peer_url: String,
    pub mldsa65_pk_hex: String,
    pub cold_master_pk_hex: String,
    pub hot_master_pk_hex: String,
    pub local_key_path: PathBuf,
    pub public_bundle_path: PathBuf,
    /// Offline air-gapped Cold SQIsign master seed (64 bytes hex), printed ONCE and NEVER written to disk.
    pub cold_master_seed_once_hex: String,
    /// Where `--force` moved the files it replaced, if there were any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_files_dir: Option<PathBuf>,
}

/// Parameters for `scruple-mint assemble-federation` (v0.2 distributed single-key ceremony).
#[derive(Debug, Clone)]
pub struct AssembleFederationParams {
    pub network: Network,
    pub threshold: u8,
    pub hot_pool_cap_grains: u64,
    pub hot_hourly_rate_limit_grains: u64,
    pub hot_daily_rate_limit_grains: u64,
    /// Optional override for `l1_policy.standard_confirmations` (defaults to network parameter).
    pub standard_confirmations: Option<u64>,
    /// Optional soft cap on total federation deposits / liabilities in grains (`None` = unlimited).
    pub max_total_deposits_grains: Option<u64>,
    /// Whether to enable Lightning-compatible SHA-256 HTLC locks (tag `0x03`) in the newly
    /// generated `federation.json` (defaults to `true` on fresh `scruple-mint assemble-federation`).
    pub enable_sha256_htlc: bool,
    pub force: bool,
}

/// Summary returned after `assemble_federation_dir`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssembleFederationOutput {
    pub federation_id: String,
    pub policy_fingerprint: String,
    pub network: Network,
    pub threshold: u8,
    pub guardians_total: u8,
    pub local_guardian_id: u8,
    pub cold_vault_address: String,
    pub hot_pool_address: String,
    pub data_dir: PathBuf,
    pub peer_urls: BTreeMap<u8, String>,
    /// Where `--force` moved the files it replaced, if there were any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_files_dir: Option<PathBuf>,
}

/// Loaded federation engine plus auto-detected v0.2 distributed mode metadata.
pub struct LoadedFederation<R: ScrupleL1Rpc> {
    pub engine: FederationEngine<R, ScrupleCashZkVerifier>,
    pub distributed: bool,
    pub peer_urls: BTreeMap<u8, String>,
}

pub(crate) fn read_json_file<T: DeserializeOwned>(path: &Path, context: &str) -> FedResult<T> {
    let bytes =
        fs::read(path).map_err(|e| FedError::Storage(format!("failed to read {context}: {e}")))?;
    serde_json::from_slice(&bytes).map_err(|e| FedError::Storage(format!("invalid {context}: {e}")))
}

pub(crate) fn read_secret_json_file<T: DeserializeOwned>(
    path: &Path,
    context: &str,
) -> FedResult<T> {
    let bytes = Zeroizing::new(
        fs::read(path).map_err(|e| FedError::Storage(format!("failed to read {context}: {e}")))?,
    );
    serde_json::from_slice(&bytes).map_err(|e| FedError::Storage(e.to_string()))
}

/// Load `<data-dir>/federation.json` without opening `federation.redb` or reading private keys.
pub fn load_federation_file_config(data_dir: &Path) -> FedResult<FederationFileConfig> {
    let cfg_path = data_dir.join(FEDERATION_CONFIG_FILE);
    read_json_file(
        &cfg_path,
        &format!(
            "{} (run `scruple-mint init-federation` or `assemble-federation` first)",
            cfg_path.display()
        ),
    )
}

fn encode_pubkey_batches(batches: BTreeMap<u32, Vec<[u8; PK_LEN]>>) -> BTreeMap<u32, Vec<String>> {
    batches
        .into_iter()
        .map(|(idx, pks)| (idx, pks.into_iter().map(hex::encode).collect()))
        .collect()
}

fn derive_primary_vault_addrs(vault_keys: &mut VaultKeyManager) -> FedResult<(String, String)> {
    let cold = vault_keys
        .derive_address(scruple_mint_fed::VaultTier::ColdReserve, 0)?
        .address;
    let hot = vault_keys
        .derive_address(scruple_mint_fed::VaultTier::HotPayoutPool, 0)?
        .address;
    Ok((cold, hot))
}

impl FederationFileConfig {
    fn from_federation_config(
        fed_id: Hash32,
        fed_cfg: &FederationConfig,
        cold_pubkey_batches: BTreeMap<u32, Vec<String>>,
        distributed: bool,
        peer_urls: BTreeMap<u8, String>,
        hot_pubkey_batches: BTreeMap<u32, Vec<String>>,
    ) -> Self {
        Self {
            federation_id_hex: hex::encode(fed_id),
            network: fed_cfg.network,
            suite_id: fed_cfg.suite_id,
            custody_mode: fed_cfg.custody_mode,
            threshold: fed_cfg.threshold,
            guardians: fed_cfg.guardians.clone(),
            fees: fed_cfg.fees.clone(),
            limits: fed_cfg.limits.clone(),
            l1_policy: fed_cfg.l1_policy.clone(),
            hot_signer_policy: fed_cfg.hot_signer_policy.clone(),
            initial_epoch_timestamp: fed_cfg.initial_epoch_timestamp,
            mint_quote_ttl_secs: Some(fed_cfg.mint_quote_ttl_secs),
            melt_quote_ttl_secs: Some(fed_cfg.melt_quote_ttl_secs),
            rbf_retry_interval_secs: Some(fed_cfg.rbf_retry_interval_secs),
            rbf_fee_step_grains: Some(fed_cfg.rbf_fee_step_grains),
            tree_sunset_secs: Some(fed_cfg.tree_sunset_secs),
            max_tree_age_epochs: fed_cfg.max_tree_age_epochs,
            max_clock_step_secs: Some(fed_cfg.max_clock_step_secs),
            max_active_unpaid_mint_quotes: Some(fed_cfg.max_active_unpaid_mint_quotes),
            max_active_unpaid_melt_quotes: Some(fed_cfg.max_active_unpaid_melt_quotes),
            enable_sha256_htlc: fed_cfg.enable_sha256_htlc,
            cold_pubkey_batches,
            distributed,
            peer_urls,
            hot_pubkey_batches,
        }
    }

    pub(crate) fn into_federation_config(
        self,
        policy_overrides: Option<PolicyOverrides>,
    ) -> (FederationConfig, bool, BTreeMap<u8, String>) {
        let mut fed_cfg = FederationConfig::default_for_network(
            self.network,
            self.threshold,
            self.guardians,
            self.initial_epoch_timestamp,
        );
        fed_cfg.suite_id = self.suite_id;
        fed_cfg.custody_mode = self.custody_mode;
        fed_cfg.fees = self.fees;
        fed_cfg.limits = self.limits;
        fed_cfg.l1_policy = self.l1_policy;
        fed_cfg.hot_signer_policy = self.hot_signer_policy;
        macro_rules! set_opt {
            ($field:ident) => {
                if let Some(v) = self.$field {
                    fed_cfg.$field = v;
                }
            };
        }
        set_opt!(mint_quote_ttl_secs);
        set_opt!(melt_quote_ttl_secs);
        set_opt!(rbf_retry_interval_secs);
        set_opt!(rbf_fee_step_grains);
        set_opt!(tree_sunset_secs);
        set_opt!(max_clock_step_secs);
        set_opt!(max_active_unpaid_mint_quotes);
        set_opt!(max_active_unpaid_melt_quotes);
        if self.max_tree_age_epochs.is_some() {
            fed_cfg.max_tree_age_epochs = self.max_tree_age_epochs;
        }
        fed_cfg.enable_sha256_htlc = self.enable_sha256_htlc;
        if let Some(ov) = policy_overrides {
            if let Some(cap) = ov.hot_pool_cap_grains {
                fed_cfg.hot_signer_policy.hot_pool_cap_grains = cap;
            }
            if let Some(hourly) = ov.hot_hourly_rate_limit_grains {
                fed_cfg.hot_signer_policy.hot_hourly_rate_limit_grains = hourly;
            }
            if let Some(daily) = ov.hot_daily_rate_limit_grains {
                fed_cfg.hot_signer_policy.hot_daily_rate_limit_grains = daily;
            }
            if let Some(enable) = ov.enable_sha256_htlc {
                fed_cfg.enable_sha256_htlc = enable;
            }
        }
        (fed_cfg, self.distributed, self.peer_urls)
    }

    /// Compute the canonical BLAKE3 policy fingerprint for this `federation.json` file.
    pub fn policy_fingerprint(&self) -> Hash32 {
        let (fed_cfg, _, _) = self.clone().into_federation_config(None);
        fed_cfg.policy_fingerprint()
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_800_000_000)
}

fn write_file_atomic(path: &Path, bytes: &[u8], secret: bool) -> FedResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| FedError::Storage(e.to_string()))?;
    }
    let rand_suffix = OsRng.next_u64();
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("scruple-mint");
    let tmp = path.with_file_name(format!(".{file_name}.{pid}.{rand_suffix:016x}.tmp"));
    {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        if secret {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        #[cfg(unix)]
        if secret {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(0o600);
            file.set_permissions(perms)
                .map_err(|e| FedError::Storage(e.to_string()))?;
        }
        #[cfg(not(unix))]
        let _ = secret;
        file.write_all(bytes)
            .map_err(|e| FedError::Storage(e.to_string()))?;
        file.sync_all()
            .map_err(|e| FedError::Storage(e.to_string()))?;
    }
    fs::rename(&tmp, path).map_err(|e| FedError::Storage(e.to_string()))?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if let Ok(dir_fd) = File::open(parent) {
            let _ = dir_fd.sync_all();
        }
    }
    Ok(())
}

/// Refuse to touch any of `names` in `data_dir`, or `extra`, unless `force` is set.
fn refuse_existing_without_force(
    data_dir: &Path,
    names: &[&str],
    extra: Option<&Path>,
    force: bool,
) -> FedResult<()> {
    if force {
        return Ok(());
    }
    let mut found: Vec<PathBuf> = names
        .iter()
        .map(|n| data_dir.join(n))
        .filter(|p| p.exists())
        .collect();
    found.extend(extra.filter(|p| p.exists()).map(Path::to_path_buf));
    if found.is_empty() {
        return Ok(());
    }
    let list: Vec<String> = found.iter().map(|p| p.display().to_string()).collect();
    Err(FedError::Conflict(format!(
        "refusing to overwrite existing federation files ({}); pass --force to move them aside \
         and start again",
        list.join(", ")
    )))
}

/// Check that the database in `data_dir`, if there is one, may be replaced, and keep it locked.
///
/// A database that an engine has ever started on is refused: from then on its keys may guard
/// deposits and its guardian may have voted, and nothing short of a migration can safely retire
/// it. Holding the returned probe keeps any daemon from opening the database until the new files
/// are in place.
fn lock_replaceable_db(data_dir: &Path) -> FedResult<Option<FedStorageProbe>> {
    let db_path = data_dir.join(STATE_DB_FILE);
    if !db_path.exists() {
        return Ok(None);
    }
    let probe = FedStorageProbe::open(&db_path).map_err(|e| {
        FedError::Conflict(format!(
            "cannot open {} to check it before replacing it (stop `scruple-mint serve` first): {e}",
            db_path.display()
        ))
    })?;
    if let Some(state) = probe.federation_state()? {
        return Err(FedError::Conflict(format!(
            "refusing --force: federation {} in {} has already been started, so its keys may \
             guard funds and its guardians may have voted. Migrate to a new federation instead, \
             or move its files out of the directory yourself if you are sure nothing is at stake",
            hex::encode(state.federation_id),
            data_dir.display()
        )));
    }
    Ok(Some(probe))
}

/// New files written beside their final paths, so nothing is moved aside until every one of
/// them is safely on disk. Any not yet committed are removed when this is dropped.
#[derive(Default)]
struct StagedFiles {
    files: Vec<(PathBuf, PathBuf)>,
}

impl StagedFiles {
    fn add(&mut self, path: &Path, bytes: &[u8], secret: bool) -> FedResult<()> {
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(".new");
        let staged = path.with_file_name(name);
        write_file_atomic(&staged, bytes, secret)?;
        self.files.push((staged, path.to_path_buf()));
        Ok(())
    }

    fn commit(mut self) -> FedResult<()> {
        for (staged, path) in std::mem::take(&mut self.files) {
            fs::rename(&staged, &path).map_err(|e| {
                FedError::Storage(format!("moving {} into place: {e}", path.display()))
            })?;
            #[cfg(unix)]
            if let Some(parent) = path.parent() {
                if let Ok(dir) = File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
        }
        Ok(())
    }
}

impl Drop for StagedFiles {
    fn drop(&mut self) {
        for (staged, _) in &self.files {
            let _ = fs::remove_file(staged);
        }
    }
}

/// Move whichever of `names` exist in `data_dir`, and `extra` if it exists, into a new
/// `replaced-<unix time>/` folder inside `data_dir` (mode `0700`), so `--force` never destroys
/// keys. Returns the folder, or `None` if there was nothing to move.
fn move_aside(data_dir: &Path, names: &[&str], extra: Option<&Path>) -> FedResult<Option<PathBuf>> {
    let mut moves: Vec<(PathBuf, String)> = names
        .iter()
        .map(|n| (data_dir.join(n), (*n).to_string()))
        .filter(|(p, _)| p.exists())
        .collect();
    if let Some(extra) = extra.filter(|p| p.exists()) {
        let name = extra.file_name().unwrap_or_default().to_string_lossy();
        moves.push((extra.to_path_buf(), format!("public-out-{name}")));
    }
    if moves.is_empty() {
        return Ok(None);
    }

    let stamp = unix_now();
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    let mut attempt = 0u32;
    let dest = loop {
        let dest = if attempt == 0 {
            data_dir.join(format!("replaced-{stamp}"))
        } else {
            data_dir.join(format!("replaced-{stamp}-{attempt}"))
        };
        match builder.create(&dest) {
            Ok(()) => break dest,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => attempt += 1,
            Err(e) => {
                return Err(FedError::Storage(format!(
                    "creating {}: {e}",
                    dest.display()
                )))
            }
        }
    };

    for (from, name) in moves {
        let to = dest.join(&name);
        if fs::rename(&from, &to).is_err() {
            // `--public-out` may sit on another filesystem, where rename cannot reach.
            fs::copy(&from, &to)
                .and_then(|_| fs::remove_file(&from))
                .map_err(|e| FedError::Storage(format!("moving {} aside: {e}", from.display())))?;
        }
    }
    #[cfg(unix)]
    for dir in [&dest, &data_dir.to_path_buf()] {
        if let Ok(fd) = File::open(dir) {
            let _ = fd.sync_all();
        }
    }
    Ok(Some(dest))
}

/// Initialize a new federation directory with ML-DSA-65 BFT keypairs, pre-derived Cold Reserve
/// SQIsign pubkey batches, online Hot Pool seeds, `federation.json`, `guardian_keys.json`, and
/// the initial `federation.redb` database.
pub fn init_federation_dir(
    data_dir: &Path,
    params: InitFederationParams,
) -> FedResult<InitFederationOutput> {
    validate_federation_quorum(params.mode, params.threshold, params.guardians_total)?;
    // M4: Refuse to clobber existing federation keys/config unless `--force` is explicitly set,
    // and even then never replace a federation that has started. Checked again under the lock
    // below; this first check only saves generating keys that would be refused.
    refuse_existing_without_force(data_dir, &FEDERATION_FILES, None, params.force)?;
    drop(lock_replaceable_db(data_dir)?);
    fs::create_dir_all(data_dir).map_err(|e| FedError::Storage(e.to_string()))?;

    let mut descriptors = Vec::with_capacity(params.guardians_total as usize);
    let mut bft_keys = Vec::with_capacity(params.guardians_total as usize);
    let mut cold_seeds: Vec<Zeroizing<[u8; 64]>> =
        Vec::with_capacity(params.guardians_total as usize);
    let mut hot_seeds: Vec<[u8; 64]> = Vec::with_capacity(params.guardians_total as usize);

    for gid in 0..params.guardians_total {
        let mut bft_seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(bft_seed.as_mut());
        let kp = GuardianBftKeypair::from_seed(gid, &bft_seed);

        // Derive sk bytes cleanly by reconstructing via fips204 deterministic seed or store seed-derived bytes.
        // We re-derive exact pk/sk using `fips204::ml_dsa_65::KG::keygen_from_seed`? `GuardianBftKeypair`
        // keeps `secret_key` private, so we serialize the 32-byte deterministic seed in `mldsa65_sk_hex`!
        let mut cold_seed = Zeroizing::new([0u8; 64]);
        let mut hot_seed = [0u8; 64];
        OsRng.fill_bytes(cold_seed.as_mut());
        OsRng.fill_bytes(&mut hot_seed);

        let cold_master_pk = derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0);
        let hot_master_pk = derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, 0);

        let url = if params.guardians_total == 1 {
            params.base_url.clone()
        } else {
            format!("{}/g{gid}", params.base_url.trim_end_matches('/'))
        };

        descriptors.push(GuardianDescriptor {
            guardian_id: gid,
            name: format!("guardian-{gid}"),
            url,
            mldsa65_pk: kp.public_key.to_vec(),
            cold_master_pk,
            hot_master_pk,
        });
        bft_keys.push(StoredBftKey {
            guardian_id: gid,
            mldsa65_pk_hex: hex::encode(kp.public_key),
            // 32-byte deterministic seed used with `GuardianBftKeypair::from_seed`
            mldsa65_seed_hex: hex::encode(*bft_seed),
        });
        cold_seeds.push(cold_seed);
        hot_seeds.push(hot_seed);
    }

    let pool_size = params.cold_pool_size.max(8);
    let mut cold_pubkey_batches = BTreeMap::new();
    let mut cold_raw_batches = BTreeMap::new();
    for idx in 0..pool_size {
        let mut hex_pks = Vec::with_capacity(cold_seeds.len());
        let mut raw_pks = Vec::with_capacity(cold_seeds.len());
        for seed in &cold_seeds {
            let pk = derive_multisig_pubkey(seed, COLD_VAULT_ACCOUNT, idx);
            hex_pks.push(hex::encode(pk));
            raw_pks.push(pk);
        }
        cold_pubkey_batches.insert(idx, hex_pks);
        cold_raw_batches.insert(idx, raw_pks);
    }

    let now = unix_now();
    let mut fed_cfg = FederationConfig::default_for_network(
        params.network,
        params.threshold,
        descriptors.clone(),
        now,
    );
    fed_cfg.custody_mode = params.mode;
    fed_cfg.hot_signer_policy.hot_pool_cap_grains = params.hot_pool_cap_grains;
    fed_cfg.hot_signer_policy.hot_hourly_rate_limit_grains = params.hot_hourly_rate_limit_grains;
    fed_cfg.hot_signer_policy.hot_daily_rate_limit_grains = params.hot_daily_rate_limit_grains;
    if let Some(confs) = params.standard_confirmations {
        fed_cfg.l1_policy.standard_confirmations = confs;
    }
    fed_cfg.limits.max_total_deposits_grains = params.max_total_deposits_grains;
    fed_cfg.enable_sha256_htlc = params.enable_sha256_htlc;
    let fed_id = fed_cfg.validate()?;
    let policy_fingerprint = hex::encode(fed_cfg.policy_fingerprint());

    let file_cfg = FederationFileConfig::from_federation_config(
        fed_id,
        &fed_cfg,
        cold_pubkey_batches,
        false,
        BTreeMap::new(),
        BTreeMap::new(),
    );

    let keys_file = GuardianKeysFile {
        bft_keys,
        hot_master_seeds_hex: hot_seeds.iter().map(hex::encode).collect(),
    };

    let mut vault_keys = VaultKeyManager::from_cold_pubkeys_and_hot_seeds(
        params.network,
        params.threshold,
        params.guardians_total,
        cold_raw_batches,
        hot_seeds,
    )?;
    let (cold_addr, hot_addr) = derive_primary_vault_addrs(&mut vault_keys)?;

    let cfg_json =
        serde_json::to_vec_pretty(&file_cfg).map_err(|e| FedError::Storage(e.to_string()))?;
    let keys_json = Zeroizing::new(
        serde_json::to_vec_pretty(&keys_file).map_err(|e| FedError::Storage(e.to_string()))?,
    );

    let mut staged = StagedFiles::default();
    staged.add(&data_dir.join(FEDERATION_CONFIG_FILE), &cfg_json, false)?;
    staged.add(
        &data_dir.join(GUARDIAN_KEYS_FILE),
        keys_json.as_slice(),
        true,
    )?;
    let db_lock = lock_replaceable_db(data_dir)?;
    let replaced_files_dir = move_aside(data_dir, &FEDERATION_FILES, None)?;
    staged.commit()?;
    drop(db_lock);

    // Initialize the `redb` database eagerly so `status` / `serve` can open it immediately.
    let _storage = FedStorage::open(data_dir.join(STATE_DB_FILE))?;

    let cold_master_seeds_once_hex = cold_seeds.iter().map(|s| hex::encode(s.as_ref())).collect();

    Ok(InitFederationOutput {
        federation_id: hex::encode(fed_id),
        policy_fingerprint,
        network: params.network,
        custody_mode: params.mode,
        threshold: params.threshold,
        guardians_total: params.guardians_total,
        cold_vault_address: cold_addr,
        hot_pool_address: hot_addr,
        data_dir: data_dir.to_path_buf(),
        cold_master_seeds_once_hex,
        replaced_files_dir,
    })
}

/// Step 1 of v0.2 distributed guardian setup: generate ONLY this guardian's 3 keys locally
/// (Cold SQIsign seed returned once and NEVER persisted, Hot SQIsign seed + ML-DSA-65 BFT seed
/// written to `<data-dir>/local_guardian_key.json` mode `0600`), and write the shareable
/// `GuardianPublicBundle` JSON to `public_out`.
pub fn init_guardian_dir(
    data_dir: &Path,
    public_out: &Path,
    params: InitGuardianParams,
) -> FedResult<InitGuardianOutput> {
    let key_path = data_dir.join(LOCAL_GUARDIAN_KEY_FILE);
    // A new key invalidates any federation already in this directory, in either mode, so every
    // file is checked, and a federation that has started is never replaced.
    refuse_existing_without_force(data_dir, &FEDERATION_FILES, Some(public_out), params.force)?;
    drop(lock_replaceable_db(data_dir)?);
    fs::create_dir_all(data_dir).map_err(|e| FedError::Storage(e.to_string()))?;

    let (cold_seed, secret_file, bundle) = generate_local_guardian_keys(
        params.guardian_id,
        params.name.clone(),
        params.api_url.clone(),
        params.peer_url.clone(),
        params.cold_hd_count.max(16),
        params.hot_hd_count.max(16),
    )?;

    let secret_json = Zeroizing::new(
        serde_json::to_vec_pretty(&secret_file).map_err(|e| FedError::Storage(e.to_string()))?,
    );
    let bundle_json =
        serde_json::to_vec_pretty(&bundle).map_err(|e| FedError::Storage(e.to_string()))?;

    // Both new files are on disk before anything moves, so a bad `--public-out` path fails
    // without losing the old key or the new cold seed.
    let mut staged = StagedFiles::default();
    staged.add(&key_path, secret_json.as_slice(), true)?;
    staged.add(public_out, &bundle_json, false)?;
    let db_lock = lock_replaceable_db(data_dir)?;
    let replaced_files_dir = move_aside(data_dir, &FEDERATION_FILES, Some(public_out))?;
    staged.commit()?;
    drop(db_lock);

    Ok(InitGuardianOutput {
        guardian_id: bundle.guardian_id,
        name: bundle.name,
        network: params.network,
        api_url: bundle.api_url,
        peer_url: bundle.peer_url,
        mldsa65_pk_hex: hex::encode(&bundle.mldsa65_pk),
        cold_master_pk_hex: hex::encode(bundle.cold_master_pk),
        hot_master_pk_hex: hex::encode(bundle.hot_master_pk),
        local_key_path: key_path,
        public_bundle_path: public_out.to_path_buf(),
        cold_master_seed_once_hex: hex::encode(cold_seed.as_ref()),
        replaced_files_dir,
    })
}

/// Step 2 of v0.2 distributed guardian setup: combine all `N` exchanged `GuardianPublicBundle`
/// JSON files with `<data-dir>/local_guardian_key.json`, enforce `3M > 2N` quorum safety &
/// unique guardian descriptors, compute the canonical `federation_id`, write `federation.json`
/// (`distributed: true`) and initialize `federation.redb`.
pub fn assemble_federation_dir(
    data_dir: &Path,
    public_files: &[PathBuf],
    params: AssembleFederationParams,
) -> FedResult<AssembleFederationOutput> {
    let cfg_path = data_dir.join(FEDERATION_CONFIG_FILE);
    // The local guardian key is this command's input, so it is the one file that stays. Even
    // re-assembling the same guardians gets a fresh database: replaying an old log under a new
    // policy can fail, so a federation that has started is refused like any other.
    const REPLACED: [&str; 3] = [FEDERATION_CONFIG_FILE, GUARDIAN_KEYS_FILE, STATE_DB_FILE];
    refuse_existing_without_force(data_dir, &REPLACED, None, params.force)?;
    drop(lock_replaceable_db(data_dir)?);
    let key_path = data_dir.join(LOCAL_GUARDIAN_KEY_FILE);
    let local_secret: LocalGuardianSecretFile = read_secret_json_file(
        &key_path,
        &format!(
            "{} (run `scruple-mint init-guardian` first)",
            key_path.display()
        ),
    )?;

    let n = u8::try_from(public_files.len())
        .map_err(|_| FedError::InvalidRequest("too many guardian public files".into()))?;
    validate_federation_quorum(CustodyMode::FederatedXsl2Tiered, params.threshold, n)?;

    let mut bundles: Vec<GuardianPublicBundle> = Vec::with_capacity(public_files.len());
    let mut seen_ids = BTreeSet::new();
    for path in public_files {
        let bundle: GuardianPublicBundle =
            read_json_file(path, &format!("guardian public bundle {}", path.display()))?;
        if !seen_ids.insert(bundle.guardian_id) {
            return Err(FedError::InvalidRequest(format!(
                "duplicate guardian_id {} in public bundle files",
                bundle.guardian_id
            )));
        }
        bundles.push(bundle);
    }
    bundles.sort_by_key(|b| b.guardian_id);

    // Verify local_guardian_key.json matches one of the public bundles (ID, ML-DSA pk, Hot pk).
    let local_bundle = bundles
        .iter()
        .find(|b| b.guardian_id == local_secret.guardian_id)
        .ok_or_else(|| {
            FedError::InvalidRequest(format!(
                "local guardian_id {} from {} not present in provided public bundles",
                local_secret.guardian_id,
                key_path.display()
            ))
        })?;
    let local_bft_kp = local_secret.decode_mldsa65_keypair()?;
    if local_bundle.mldsa65_pk != local_bft_kp.public_key.as_slice() {
        return Err(FedError::Quorum(format!(
            "local ML-DSA-65 keypair in {} does not match public bundle for guardian {}",
            key_path.display(),
            local_secret.guardian_id
        )));
    }
    let local_hot_seed = local_secret.decode_hot_master_seed()?;
    let expected_hot_pk0 = derive_multisig_pubkey(&local_hot_seed, HOT_POOL_ACCOUNT, 0);
    if local_bundle.hot_master_pk != expected_hot_pk0 {
        return Err(FedError::InvalidRequest(format!(
            "local Hot SQIsign seed in {} does not match public bundle hot_master_pk for guardian {}",
            key_path.display(),
            local_secret.guardian_id
        )));
    }

    let (descriptors, _quorum, mut vault_keys) =
        build_single_guardian_setup(params.network, params.threshold, &bundles, &local_secret)?;
    validate_guardian_descriptors(&descriptors)?;

    let fed_id = compute_federation_id(params.threshold, n, SUITE_PQ_STARK_BLAKE3, &descriptors)?;

    // H6: Use shared `transpose_pubkey_batches` (curve-validates EVERY pre-derived Cold & Hot pubkey!).
    let (raw_cold_batches, raw_hot_batches) = transpose_pubkey_batches(&bundles)?;
    let cold_pubkey_batches = encode_pubkey_batches(raw_cold_batches);
    let hot_pubkey_batches = encode_pubkey_batches(raw_hot_batches);
    let peer_urls: BTreeMap<u8, String> = bundles
        .iter()
        .map(|b| (b.guardian_id, b.peer_url.trim_end_matches('/').to_string()))
        .collect();

    // Use deterministic genesis timestamp `0` across all `N` independently assembled servers so
    // servers assembled at different wall-clock times agree bit-for-bit on initial state; the
    // first distributed BFT `AdvanceClock` round immediately adopts the quorum median Unix time.
    let initial_ts = 0u64;
    let mut fed_cfg = FederationConfig::default_for_network(
        params.network,
        params.threshold,
        descriptors,
        initial_ts,
    );
    fed_cfg.custody_mode = CustodyMode::FederatedXsl2Tiered;
    fed_cfg.hot_signer_policy.hot_pool_cap_grains = params.hot_pool_cap_grains;
    fed_cfg.hot_signer_policy.hot_hourly_rate_limit_grains = params.hot_hourly_rate_limit_grains;
    fed_cfg.hot_signer_policy.hot_daily_rate_limit_grains = params.hot_daily_rate_limit_grains;
    if let Some(confs) = params.standard_confirmations {
        fed_cfg.l1_policy.standard_confirmations = confs;
    }
    fed_cfg.limits.max_total_deposits_grains = params.max_total_deposits_grains;
    fed_cfg.enable_sha256_htlc = params.enable_sha256_htlc;
    let validated_fed_id = fed_cfg.validate()?;
    debug_assert_eq!(validated_fed_id, fed_id);
    let policy_fingerprint = hex::encode(fed_cfg.policy_fingerprint());

    let file_cfg = FederationFileConfig::from_federation_config(
        fed_id,
        &fed_cfg,
        cold_pubkey_batches,
        true,
        peer_urls.clone(),
        hot_pubkey_batches,
    );

    let (cold_addr, hot_addr) = derive_primary_vault_addrs(&mut vault_keys)?;

    let cfg_json =
        serde_json::to_vec_pretty(&file_cfg).map_err(|e| FedError::Storage(e.to_string()))?;
    let mut staged = StagedFiles::default();
    staged.add(&cfg_path, &cfg_json, false)?;
    let db_lock = lock_replaceable_db(data_dir)?;
    let replaced_files_dir = move_aside(data_dir, &REPLACED, None)?;
    staged.commit()?;
    drop(db_lock);

    // Eagerly initialize local `redb` database.
    let _storage = FedStorage::open(data_dir.join(STATE_DB_FILE))?;

    Ok(AssembleFederationOutput {
        federation_id: hex::encode(fed_id),
        policy_fingerprint,
        network: params.network,
        threshold: params.threshold,
        guardians_total: n,
        local_guardian_id: local_secret.guardian_id,
        cold_vault_address: cold_addr,
        hot_pool_address: hot_addr,
        data_dir: data_dir.to_path_buf(),
        peer_urls,
        replaced_files_dir,
    })
}

pub(crate) fn decode_pubkey_batches(
    batches: &BTreeMap<u32, Vec<String>>,
    label: &str,
) -> FedResult<BTreeMap<u32, Vec<[u8; PK_LEN]>>> {
    let mut out: BTreeMap<u32, Vec<[u8; PK_LEN]>> = BTreeMap::new();
    for (idx, hex_list) in batches {
        let mut pks = Vec::with_capacity(hex_list.len());
        for h in hex_list {
            let raw = hex::decode(h)
                .map_err(|e| FedError::Storage(format!("invalid {label} pubkey hex: {e}")))?;
            let pk: [u8; PK_LEN] = raw
                .try_into()
                .map_err(|_| FedError::Storage(format!("{label} pubkey must be 83 bytes")))?;
            pks.push(pk);
        }
        out.insert(*idx, pks);
    }
    Ok(out)
}

/// Auto-detect v0.2 distributed single-key config (`distributed: true` + `local_guardian_key.json`)
/// vs v0.1 single-host config (`guardian_keys.json`) and load `FederationEngine`.
pub fn load_federation_auto<R: ScrupleL1Rpc>(
    data_dir: &Path,
    rpc: R,
    expected_network: Option<Network>,
    policy_overrides: Option<PolicyOverrides>,
) -> FedResult<LoadedFederation<R>> {
    let cfg_path = data_dir.join(FEDERATION_CONFIG_FILE);
    let file_cfg: FederationFileConfig = read_json_file(
        &cfg_path,
        &format!(
            "{} (run `scruple-mint init-federation` or `assemble-federation` first)",
            cfg_path.display()
        ),
    )?;

    if let Some(net) = expected_network {
        if file_cfg.network != net {
            return Err(FedError::InvalidRequest(format!(
                "data-dir is configured for network {}, but --network {net} was requested",
                file_cfg.network
            )));
        }
    }

    let n = u8::try_from(file_cfg.guardians.len())
        .map_err(|_| FedError::InvalidRequest("too many guardians".into()))?;
    validate_federation_quorum(file_cfg.custody_mode, file_cfg.threshold, n)?;
    validate_guardian_descriptors(&file_cfg.guardians)?;

    let cold_batches = decode_pubkey_batches(&file_cfg.cold_pubkey_batches, "cold")?;

    let (quorum, vault_keys) = if file_cfg.distributed {
        let key_path = data_dir.join(LOCAL_GUARDIAN_KEY_FILE);
        let local_secret: LocalGuardianSecretFile =
            read_secret_json_file(&key_path, &key_path.display().to_string())?;
        let local_bft_kp = local_secret.decode_mldsa65_keypair()?;
        let quorum = GuardianQuorum::new_single_local(
            file_cfg.threshold,
            &file_cfg.guardians,
            local_bft_kp,
        )?;
        let hot_batches = decode_pubkey_batches(&file_cfg.hot_pubkey_batches, "hot")?;
        let local_hot_seed = local_secret.decode_hot_master_seed()?;
        let vault_keys = VaultKeyManager::from_single_guardian_hot_seed(
            file_cfg.network,
            file_cfg.threshold,
            n,
            cold_batches,
            hot_batches,
            local_secret.guardian_id,
            *local_hot_seed,
        )?;
        vault_keys.validate_all_pubkey_batches()?;
        (quorum, vault_keys)
    } else {
        let keys_file: GuardianKeysFile =
            read_secret_json_file(&data_dir.join(GUARDIAN_KEYS_FILE), "guardian keys")?;

        let mut local_signers = Vec::with_capacity(keys_file.bft_keys.len());
        for bk in &keys_file.bft_keys {
            let seed_bytes = Zeroizing::new(
                hex::decode(&bk.mldsa65_seed_hex)
                    .map_err(|e| FedError::Storage(format!("invalid BFT key hex: {e}")))?,
            );
            let kp = if seed_bytes.len() == 32 {
                let mut seed = Zeroizing::new([0u8; 32]);
                seed.copy_from_slice(&seed_bytes);
                GuardianBftKeypair::from_seed(bk.guardian_id, &seed)
            } else {
                let pk_bytes = hex::decode(&bk.mldsa65_pk_hex)
                    .map_err(|e| FedError::Storage(format!("invalid BFT pk hex: {e}")))?;
                GuardianBftKeypair::from_bytes(bk.guardian_id, &pk_bytes, &seed_bytes)?
            };
            local_signers.push(kp);
        }

        let quorum = GuardianQuorum::new(file_cfg.threshold, &file_cfg.guardians, local_signers)?;

        let mut hot_seeds = Vec::with_capacity(keys_file.hot_master_seeds_hex.len());
        for h in &keys_file.hot_master_seeds_hex {
            let raw = Zeroizing::new(
                hex::decode(h)
                    .map_err(|e| FedError::Storage(format!("invalid hot seed hex: {e}")))?,
            );
            let seed: [u8; 64] = raw
                .as_slice()
                .try_into()
                .map_err(|_| FedError::Storage("hot master seed must be 64 bytes".into()))?;
            hot_seeds.push(seed);
        }

        let vault_keys = VaultKeyManager::from_cold_pubkeys_and_hot_seeds(
            file_cfg.network,
            file_cfg.threshold,
            n,
            cold_batches,
            hot_seeds,
        )?;
        (quorum, vault_keys)
    };

    let (fed_cfg, distributed, peer_urls) = file_cfg.into_federation_config(policy_overrides);

    let storage = FedStorage::open(data_dir.join(STATE_DB_FILE))?;
    let engine = FederationEngine::new(
        fed_cfg,
        quorum,
        vault_keys,
        storage,
        rpc,
        ScrupleCashZkVerifier,
    )?;

    Ok(LoadedFederation {
        engine,
        distributed,
        peer_urls,
    })
}

/// Load a `FederationEngine<R, ScrupleCashZkVerifier>` from an initialized `--data-dir`
/// (supports both v0.1 single-host and v0.2 distributed single-key configurations).
pub fn load_federation_engine<R: ScrupleL1Rpc>(
    data_dir: &Path,
    rpc: R,
    expected_network: Option<Network>,
    policy_overrides: Option<PolicyOverrides>,
) -> FedResult<FederationEngine<R, ScrupleCashZkVerifier>> {
    load_federation_auto(data_dir, rpc, expected_network, policy_overrides).map(|l| l.engine)
}

/// Optional CLI overrides for policy limits and feature toggles when starting `scruple-mint serve`.
#[derive(Debug, Clone, Default)]
pub struct PolicyOverrides {
    pub hot_pool_cap_grains: Option<u64>,
    pub hot_hourly_rate_limit_grains: Option<u64>,
    pub hot_daily_rate_limit_grains: Option<u64>,
    pub enable_sha256_htlc: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple_cash_core::{LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256, LOCK_TAG_P2PK};
    use scruple_mint_fed::MockScrupleL1Rpc;

    #[test]
    fn federation_file_config_safe_rolling_upgrade_defaults_and_fresh_init_enable_sha256_htlc() {
        // 1. Fresh federation initialized with `enable_sha256_htlc: true` explicitly writes `true`
        //    to `federation.json` and advertises `[1, 2, 3]`.
        let dir = tempfile::tempdir().unwrap();
        let _ = init_federation_dir(
            dir.path(),
            InitFederationParams {
                network: Network::Devnet,
                mode: CustodyMode::SingleNodeDev,
                threshold: 1,
                guardians_total: 1,
                base_url: "http://127.0.0.1:3338".into(),
                hot_pool_cap_grains: 50_000_000_000,
                hot_hourly_rate_limit_grains: 5_000_000_000,
                hot_daily_rate_limit_grains: 25_000_000_000,
                standard_confirmations: None,
                max_total_deposits_grains: None,
                cold_pool_size: 8,
                enable_sha256_htlc: true,
                force: false,
            },
        )
        .unwrap();

        let cfg_path = dir.path().join(FEDERATION_CONFIG_FILE);
        let mut raw_val: serde_json::Value =
            serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
        assert_eq!(raw_val["enable_sha256_htlc"], serde_json::json!(true));

        {
            let loaded = load_federation_auto(
                dir.path(),
                MockScrupleL1Rpc::new(Network::Devnet),
                Some(Network::Devnet),
                None,
            )
            .unwrap();
            let info = loaded.engine.info().unwrap();
            assert_eq!(
                info.supported_lock_tags,
                vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256]
            );
            assert!(info.supports_lock_tag(LOCK_TAG_HTLC_SHA256));
        }

        // `--disable-sha256-htlc` CLI override disables 0x03 on a `true` federation.json.
        {
            let loaded_dis = load_federation_auto(
                dir.path(),
                MockScrupleL1Rpc::new(Network::Devnet),
                Some(Network::Devnet),
                Some(PolicyOverrides {
                    enable_sha256_htlc: Some(false),
                    ..PolicyOverrides::default()
                }),
            )
            .unwrap();
            let info_dis = loaded_dis.engine.info().unwrap();
            assert_eq!(
                info_dis.supported_lock_tags,
                vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]
            );
            assert!(!info_dis.supports_lock_tag(LOCK_TAG_HTLC_SHA256));
        }

        // 2. Legacy `federation.json` omitting `enable_sha256_htlc` MUST default safely to `false`
        //    (`supported_lock_tags == [1, 2]`) so rolling binary upgrades never split `/v1/info`
        //    quorum or break lagging guardians!
        raw_val
            .as_object_mut()
            .unwrap()
            .remove("enable_sha256_htlc");
        let parsed: FederationFileConfig = serde_json::from_value(raw_val.clone()).unwrap();
        assert!(!parsed.enable_sha256_htlc);
        let (fed_cfg_legacy, _, _) = parsed.clone().into_federation_config(None);
        assert!(!fed_cfg_legacy.enable_sha256_htlc);
        assert_eq!(
            fed_cfg_legacy.supported_lock_tags(),
            vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]
        );

        // Persist the legacy JSON (without `enable_sha256_htlc`) and boot a real FederationEngine.
        fs::write(&cfg_path, serde_json::to_vec_pretty(&raw_val).unwrap()).unwrap();
        {
            let loaded_legacy = load_federation_auto(
                dir.path(),
                MockScrupleL1Rpc::new(Network::Devnet),
                Some(Network::Devnet),
                None,
            )
            .unwrap();
            let info_legacy = loaded_legacy.engine.info().unwrap();
            assert!(!loaded_legacy.engine.config().enable_sha256_htlc);
            assert_eq!(
                info_legacy.supported_lock_tags,
                vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]
            );
            assert!(!info_legacy.supports_lock_tag(LOCK_TAG_HTLC_SHA256));
        }

        // `--enable-sha256-htlc` CLI override opts a legacy `federation.json` into `[1, 2, 3]`.
        {
            let loaded_opt_in = load_federation_auto(
                dir.path(),
                MockScrupleL1Rpc::new(Network::Devnet),
                Some(Network::Devnet),
                Some(PolicyOverrides {
                    enable_sha256_htlc: Some(true),
                    ..PolicyOverrides::default()
                }),
            )
            .unwrap();
            let info_opt_in = loaded_opt_in.engine.info().unwrap();
            assert!(loaded_opt_in.engine.config().enable_sha256_htlc);
            assert_eq!(
                info_opt_in.supported_lock_tags,
                vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256]
            );
            assert!(info_opt_in.supports_lock_tag(LOCK_TAG_HTLC_SHA256));
        }

        // 3. Fresh init with `enable_sha256_htlc: false` explicitly writes `false`.
        let dir_dis = tempfile::tempdir().unwrap();
        let _ = init_federation_dir(
            dir_dis.path(),
            InitFederationParams {
                network: Network::Devnet,
                mode: CustodyMode::SingleNodeDev,
                threshold: 1,
                guardians_total: 1,
                base_url: "http://127.0.0.1:3338".into(),
                hot_pool_cap_grains: 50_000_000_000,
                hot_hourly_rate_limit_grains: 5_000_000_000,
                hot_daily_rate_limit_grains: 25_000_000_000,
                standard_confirmations: None,
                max_total_deposits_grains: None,
                cold_pool_size: 8,
                enable_sha256_htlc: false,
                force: false,
            },
        )
        .unwrap();
        let raw_dis: serde_json::Value =
            serde_json::from_slice(&fs::read(dir_dis.path().join(FEDERATION_CONFIG_FILE)).unwrap())
                .unwrap();
        assert_eq!(raw_dis["enable_sha256_htlc"], serde_json::json!(false));

        // 4. Fresh distributed `assemble_federation_dir` writes `enable_sha256_htlc` explicitly.
        let dist_dir = tempfile::tempdir().unwrap();
        let mut g_dirs = Vec::new();
        let mut bundles = Vec::new();
        for gid in 1u8..=4 {
            let gd = dist_dir.path().join(format!("g{gid}"));
            let pb = dist_dir.path().join(format!("g{gid}.pub.json"));
            let _ = init_guardian_dir(
                &gd,
                &pb,
                InitGuardianParams {
                    network: Network::Devnet,
                    guardian_id: gid,
                    name: format!("g{gid}"),
                    api_url: format!("http://127.0.0.1:{}", 3340 + gid as u16),
                    peer_url: format!("http://127.0.0.1:{}", 4340 + gid as u16),
                    cold_hd_count: 16,
                    hot_hd_count: 16,
                    force: false,
                },
            )
            .unwrap();
            g_dirs.push(gd);
            bundles.push(pb);
        }
        let _ = assemble_federation_dir(
            &g_dirs[0],
            &bundles,
            AssembleFederationParams {
                network: Network::Devnet,
                threshold: 3,
                hot_pool_cap_grains: 50_000_000_000,
                hot_hourly_rate_limit_grains: 5_000_000_000,
                hot_daily_rate_limit_grains: 25_000_000_000,
                standard_confirmations: None,
                max_total_deposits_grains: None,
                enable_sha256_htlc: true,
                force: false,
            },
        )
        .unwrap();
        let raw_dist_en: serde_json::Value =
            serde_json::from_slice(&fs::read(g_dirs[0].join(FEDERATION_CONFIG_FILE)).unwrap())
                .unwrap();
        assert_eq!(raw_dist_en["enable_sha256_htlc"], serde_json::json!(true));

        let _ = assemble_federation_dir(
            &g_dirs[1],
            &bundles,
            AssembleFederationParams {
                network: Network::Devnet,
                threshold: 3,
                hot_pool_cap_grains: 50_000_000_000,
                hot_hourly_rate_limit_grains: 5_000_000_000,
                hot_daily_rate_limit_grains: 25_000_000_000,
                standard_confirmations: None,
                max_total_deposits_grains: None,
                enable_sha256_htlc: false,
                force: false,
            },
        )
        .unwrap();
        let raw_dist_dis: serde_json::Value =
            serde_json::from_slice(&fs::read(g_dirs[1].join(FEDERATION_CONFIG_FILE)).unwrap())
                .unwrap();
        assert_eq!(raw_dist_dis["enable_sha256_htlc"], serde_json::json!(false));
    }
}
