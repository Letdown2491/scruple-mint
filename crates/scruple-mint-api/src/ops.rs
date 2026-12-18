//! Distributed operator tooling for v0.2 multi-server federations:
//!
//! 1. **Out-of-band `M`-of-`N` ML-DSA-65 Governance (`sign` -> `combine` -> `submit`)**:
//!    Executes `ResetCircuitBreaker`, `ResetFastConfs`, `ForceRotateTree`, `PruneTree`, and
//!    `EnterMigrating` through guardian consensus without ever exporting private keys or
//!    opening the live daemon's `federation.redb` file lock.
//! 2. **Distributed Read-Only Cold Refill Export & Air-Gapped Cold Signing (`export-refill`,
//!    `sign-refill`, `combine-refill`, `broadcast-refill`)**:
//!    Exports Cold -> Hot refill transactions directly from `federation.json` + L1 RPC without
//!    mutating local `redb` or desynchronizing `next_batch_seq`, and signs/combines/finalizes
//!    them offline using the 64-byte hex `cold_master_seed_once_hex` printed by `init-guardian`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use reqwest::header::CONTENT_TYPE;
use scruple_cash_core::{
    compute_federation_id, format_address_bech32m, validate_federation_quorum,
    validate_guardian_descriptors, Hash32, Network, ADDR_VERSION_MULTISIG_SQISIGN_L1, PK_LEN,
};
use scruple_mint_fed::{
    export_cold_to_hot_refill, sign_cold_refill_partial_tx, BftActionOutcome, ColdRefillExport,
    FedError, FedResult, GovernanceActionSpec, GovernanceBundle, GuardianBftKeypair,
    GuardianQuorum, LocalGuardianSecretFile, MultisigDescriptor, PartialTx, ScrupleL1Rpc,
    VaultKeyManager, VaultTier, VaultUtxoRecord, XSLMS_PREFIX,
};

use crate::bft_driver::{
    build_signed_peer_auth_headers, ForwardActionRequest, DEFAULT_FORWARD_TIMEOUT,
};
use crate::config::{
    decode_pubkey_batches, load_federation_file_config, read_json_file, read_secret_json_file,
    FederationFileConfig, LOCAL_GUARDIAN_KEY_FILE,
};

/// Default fallback Cold HD scan bound when neither `ColdRefillExport::input_derivation_indices`
/// nor `federation.json` is supplied to `sign-refill`.
pub const DEFAULT_COLD_SIGN_MAX_SCAN_INDEX: u32 = 1024;

/// Default ceiling on a Cold refill's fee when the operator does not pass one. Fixed in the
/// binary rather than read from `federation.json`, so an edited file cannot raise it.
pub const DEFAULT_MAX_REFILL_FEE_GRAINS: u64 = 500_000;

/// What a Cold refill is checked against before anyone signs or broadcasts it.
#[derive(Debug, Clone, Copy)]
pub struct RefillCheck<'a> {
    /// The federation's public `federation.json`.
    pub federation_json_path: &'a Path,
    /// Federation id the operator confirmed at setup. When set, a `federation.json` describing
    /// any other federation is refused outright instead of relying on a visual comparison.
    pub expected_federation_id: Option<Hash32>,
    /// Fee ceiling in grains (defaults to [`DEFAULT_MAX_REFILL_FEE_GRAINS`]).
    pub max_fee_grains: Option<u64>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_800_000_000)
}

fn load_quorum_and_fed_id(file_cfg: &FederationFileConfig) -> FedResult<(Hash32, GuardianQuorum)> {
    let n = u8::try_from(file_cfg.guardians.len())
        .map_err(|_| FedError::InvalidRequest("too many guardians".into()))?;
    validate_federation_quorum(file_cfg.custody_mode, file_cfg.threshold, n)?;
    validate_guardian_descriptors(&file_cfg.guardians)?;
    let fed_id = compute_federation_id(
        file_cfg.threshold,
        n,
        file_cfg.suite_id,
        &file_cfg.guardians,
    )?;
    let quorum = GuardianQuorum::new(file_cfg.threshold, &file_cfg.guardians, Vec::new())?;
    Ok((fed_id, quorum))
}

fn load_local_distributed_signer(
    data_dir: &Path,
    file_cfg: &FederationFileConfig,
) -> FedResult<(
    Hash32,
    GuardianQuorum,
    LocalGuardianSecretFile,
    GuardianBftKeypair,
)> {
    if !file_cfg.distributed {
        return Err(FedError::InvalidRequest(
            "this command requires a distributed federation (`distributed: true` in federation.json)"
                .into(),
        ));
    }
    let (fed_id, _) = load_quorum_and_fed_id(file_cfg)?;
    let key_path = data_dir.join(LOCAL_GUARDIAN_KEY_FILE);
    let local_secret: LocalGuardianSecretFile =
        read_secret_json_file(&key_path, &key_path.display().to_string())?;
    let local_bft_kp = local_secret.decode_mldsa65_keypair()?;
    let quorum = GuardianQuorum::new_single_local(
        file_cfg.threshold,
        &file_cfg.guardians,
        local_bft_kp.clone(),
    )?;
    Ok((fed_id, quorum, local_secret, local_bft_kp))
}

// ---------------------------------------------------------------------------
// 1. Distributed Governance CLI Operations (zero redb access)
// ---------------------------------------------------------------------------

/// Sign a governance action using ONLY this server's local ML-DSA-65 key
/// (`<data-dir>/local_guardian_key.json`) and `<data-dir>/federation.json`.
/// Never opens `federation.redb` and never exports private key material.
pub fn sign_governance_action_dir(
    data_dir: &Path,
    action: GovernanceActionSpec,
    nonce: u64,
    max_epoch_seq: u64,
) -> FedResult<GovernanceBundle> {
    let file_cfg = load_federation_file_config(data_dir)?;
    let (fed_id, quorum, _secret, local_kp) = load_local_distributed_signer(data_dir, &file_cfg)?;
    let bundle = GovernanceBundle::sign_local(fed_id, action, nonce, max_epoch_seq, &local_kp)?;
    // Sanity-verify our own signature against federation.json before returning.
    let digest = bundle.cert.digest();
    for gs in &bundle.cert.sigs {
        quorum.verify_single_sig(gs.guardian_id, &digest, &gs.sig)?;
    }
    Ok(bundle)
}

/// Merge `>= M` guardian-signed [`GovernanceBundle`] files into a single verified quorum bundle
/// using only `<data-dir>/federation.json` (no private keys and no `federation.redb` access).
pub fn combine_governance_bundles_dir(
    data_dir: &Path,
    bundles: &[GovernanceBundle],
) -> FedResult<GovernanceBundle> {
    let file_cfg = load_federation_file_config(data_dir)?;
    let (fed_id, quorum) = load_quorum_and_fed_id(&file_cfg)?;
    GovernanceBundle::combine(&quorum, &fed_id, bundles)
}

/// Submit a combined `>= M`-signed [`GovernanceBundle`] to a running distributed guardian via its
/// authenticated `/internal/v1/bft/forward` peer endpoint. Uses only `federation.json` and
/// `local_guardian_key.json` (never touches `federation.redb`).
pub async fn submit_governance_bundle_dir(
    data_dir: &Path,
    bundle: GovernanceBundle,
    peer_url_override: Option<&str>,
) -> FedResult<BftActionOutcome> {
    let file_cfg = load_federation_file_config(data_dir)?;
    let (fed_id, quorum, local_secret, local_kp) =
        load_local_distributed_signer(data_dir, &file_cfg)?;
    bundle.verify_quorum(&quorum, &fed_id, 1)?;

    let (target_guardian_id, target_peer) = match peer_url_override {
        Some(url) if !url.trim().is_empty() => {
            let normalized = url.trim().trim_end_matches('/').to_string();
            let matched_gid = file_cfg
                .peer_urls
                .iter()
                .find(|(_, configured)| configured.trim().trim_end_matches('/') == normalized)
                .map(|(&gid, _)| gid)
                .unwrap_or(local_secret.guardian_id);
            (matched_gid, normalized)
        }
        _ => {
            let url = file_cfg
                .peer_urls
                .get(&local_secret.guardian_id)
                .cloned()
                .ok_or_else(|| {
                    FedError::InvalidRequest(format!(
                        "no peer_url configured for local guardian {} in federation.json (pass --peer-url)",
                        local_secret.guardian_id
                    ))
                })?
                .trim_end_matches('/')
                .to_string();
            (local_secret.guardian_id, url)
        }
    };

    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let mut fwd = ForwardActionRequest {
        federation_id: fed_id,
        from_guardian_id: local_secret.guardian_id,
        min_view: 0,
        timestamp_unix: unix_now(),
        nonce,
        view_change_msgs: Vec::new(),
        action: bundle.into_bft_action(),
        sig: Vec::new(),
    };
    let digest = fwd.digest();
    fwd.sig = local_kp.sign(&digest)?.signature;

    let forward_path = "/internal/v1/bft/forward";
    let body_bytes = serde_json::to_vec(&fwd)
        .map_err(|e| FedError::InvalidRequest(format!("serialize ForwardActionRequest: {e}")))?;
    let auth_headers = build_signed_peer_auth_headers(
        &fed_id,
        local_secret.guardian_id,
        target_guardian_id,
        "POST",
        forward_path,
        &body_bytes,
        |d| local_kp.sign(d),
    )?;

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(DEFAULT_FORWARD_TIMEOUT)
        .build()
        .map_err(|e| FedError::Rpc(format!("failed to construct HTTP client: {e}")))?;

    let url = format!("{target_peer}{forward_path}");
    let resp = client
        .post(&url)
        .headers(auth_headers)
        .header(CONTENT_TYPE, "application/json")
        .body(body_bytes)
        .send()
        .await
        .map_err(|e| FedError::Rpc(format!("POST {url} failed: {e}")))?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| FedError::Rpc(format!("failed reading response from {url}: {e}")))?;
    if !status.is_success() {
        return Err(FedError::Rpc(format!(
            "POST {url} returned HTTP {status}: {body}"
        )));
    }
    serde_json::from_str::<BftActionOutcome>(&body).map_err(|e| {
        FedError::Rpc(format!(
            "invalid BftActionOutcome JSON from {url}: {e} (body: {body})"
        ))
    })
}

// ---------------------------------------------------------------------------
// 2. Distributed Read-Only Cold Refill Export & Air-Gapped Cold Signing
// ---------------------------------------------------------------------------

/// Export an unsigned Cold Reserve -> Hot Payout Pool refill transaction in distributed mode
/// strictly read-only: reads ONLY `federation.json` and the local Scruple L1 full node RPC,
/// never opens `federation.redb`, never accesses private keys, and never mutates local
/// `next_batch_seq` or `VAULT_UTXOS_TABLE`.
pub fn export_distributed_cold_refill_dir<R: ScrupleL1Rpc>(
    data_dir: &Path,
    rpc: &R,
    expected_network: Option<Network>,
    refill_amount_grains: u64,
) -> FedResult<ColdRefillExport> {
    let file_cfg = load_federation_file_config(data_dir)?;
    if let Some(net) = expected_network {
        if file_cfg.network != net {
            return Err(FedError::InvalidRequest(format!(
                "data-dir is configured for network {}, but --network {net} was requested",
                file_cfg.network
            )));
        }
    }
    if !file_cfg.distributed {
        return Err(FedError::InvalidRequest(
            "export_distributed_cold_refill_dir requires a distributed federation".into(),
        ));
    }
    let n = u8::try_from(file_cfg.guardians.len())
        .map_err(|_| FedError::InvalidRequest("too many guardians".into()))?;
    validate_federation_quorum(file_cfg.custody_mode, file_cfg.threshold, n)?;
    validate_guardian_descriptors(&file_cfg.guardians)?;

    let cold_batches = decode_pubkey_batches(&file_cfg.cold_pubkey_batches, "cold")?;
    let hot_batches = decode_pubkey_batches(&file_cfg.hot_pubkey_batches, "hot")?;
    let mut vault_keys = VaultKeyManager::from_public_batches_only(
        file_cfg.network,
        file_cfg.threshold,
        n,
        cold_batches,
        hot_batches,
    )?;
    vault_keys.validate_all_pubkey_batches()?;

    let cold_addr_hashes = vault_keys.tracked_addr_hashes(Some(VaultTier::ColdReserve));
    let l1_utxos = rpc.utxos(&cold_addr_hashes)?;
    let mut cold_records: Vec<VaultUtxoRecord> = Vec::with_capacity(l1_utxos.len());
    for su in l1_utxos {
        if let Some(derived) = vault_keys.lookup_by_hash(&su.utxo.output.addr_hash) {
            if derived.tier == VaultTier::ColdReserve {
                cold_records.push(VaultUtxoRecord {
                    tier: VaultTier::ColdReserve,
                    derivation_index: derived.index,
                    outpoint: su.outpoint,
                    utxo: su.utxo,
                    mature: su.mature,
                    reserved_by_batch: None,
                });
            }
        }
    }

    let hot_target = vault_keys.derive_address(VaultTier::HotPayoutPool, 0)?;
    let cold_change = vault_keys.derive_address(VaultTier::ColdReserve, 0)?;

    export_cold_to_hot_refill(
        file_cfg.network,
        &cold_records,
        &hot_target,
        &cold_change,
        refill_amount_grains,
        &vault_keys,
        &file_cfg.hot_signer_policy,
    )
}

/// Parse a Cold refill input accepted by `sign-refill`, `combine-refill`, and `broadcast-refill`:
/// - a [`ColdRefillExport`] JSON (produced by `export-refill --out`),
/// - a raw [`PartialTx`] JSON (produced by `sign-refill` / `combine-refill` / `scruple multisig`),
/// - or an `xslms1:p:...` QR payload string.
pub fn parse_refill_input(raw: &str) -> FedResult<(PartialTx, Vec<u32>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(FedError::InvalidRequest("empty refill input".into()));
    }
    if trimmed.starts_with(XSLMS_PREFIX) {
        let (_net, ptx) = PartialTx::from_xslms_qr(trimmed)?;
        return Ok((ptx, Vec::new()));
    }
    if let Ok(export) = serde_json::from_str::<ColdRefillExport>(trimmed) {
        export.partial_tx.validate()?;
        return Ok((export.partial_tx, export.input_derivation_indices));
    }
    let ptx: PartialTx = serde_json::from_str(trimmed).map_err(|e| {
        FedError::InvalidRequest(format!(
            "refill input must be ColdRefillExport JSON, PartialTx JSON, or xslms1:p: QR: {e}"
        ))
    })?;
    ptx.validate()?;
    Ok((ptx, Vec::new()))
}

/// Decode a 64-byte Cold Reserve master seed from hex (as printed by `init-guardian`'s
/// `cold_master_seed_once_hex`), keeping secret bytes zeroized on drop.
pub fn decode_cold_seed_hex(raw_hex: &str) -> FedResult<Zeroizing<[u8; 64]>> {
    let trimmed = raw_hex.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes = Zeroizing::new(
        hex::decode(stripped)
            .map_err(|e| FedError::InvalidRequest(format!("invalid cold seed hex: {e}")))?,
    );
    if bytes.len() != 64 {
        return Err(FedError::InvalidRequest(format!(
            "cold master seed must be 64 bytes (128 hex chars), got {} bytes",
            bytes.len()
        )));
    }
    let mut seed = Zeroizing::new([0u8; 64]);
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefillSigProgress {
    pub addr_hash_hex: String,
    pub signatures: usize,
    pub threshold: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefillSignOutput {
    pub txid: String,
    pub added_signatures: usize,
    pub matched_descriptors: usize,
    pub ready_to_finalize: bool,
    pub progress: Vec<RefillSigProgress>,
    pub inspection: RefillInspection,
    pub partial_tx: PartialTx,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefillCombineOutput {
    pub txid: String,
    pub merged_signatures: usize,
    pub ready_to_finalize: bool,
    pub progress: Vec<RefillSigProgress>,
    pub partial_tx: PartialTx,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefillBroadcastOutput {
    pub txid: String,
    pub raw_tx_hex: String,
    pub raw_tx_bytes: usize,
    pub broadcast: bool,
}

fn format_progress(ptx: &PartialTx) -> FedResult<(Vec<RefillSigProgress>, bool)> {
    let raw = ptx.signature_progress()?;
    let ready = !raw.is_empty() && raw.iter().all(|(_, have, need)| *have >= *need as usize);
    let progress = raw
        .into_iter()
        .map(|(ah, have, need)| RefillSigProgress {
            addr_hash_hex: hex::encode(ah),
            signatures: have,
            threshold: need,
        })
        .collect();
    Ok((progress, ready))
}

/// One spent Cold Reserve input, as shown to an operator before signing a refill.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefillInputSummary {
    pub address: String,
    pub cold_derivation_index: u32,
    pub amount_grains: u64,
}

/// Where a refill output pays, as checked against the federation's own vault addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefillOutputRole {
    /// Hot Payout Pool index 0, the refill destination used by `export-refill`.
    HotPayoutPool,
    /// Cold Reserve index 0, the change address used by `export-refill`.
    ColdReserveChange,
}

/// One refill output, as shown to an operator before signing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefillOutputSummary {
    pub address: String,
    pub role: RefillOutputRole,
    pub amount_grains: u64,
}

/// Everything an operator must see before co-signing a Cold -> Hot refill, after
/// [`inspect_refill`] has checked it against the federation's public `federation.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefillInspection {
    /// Federation id recomputed from `federation.json`. Operators must compare it against the
    /// id they confirmed out-of-band at setup: it commits to the guardians' master keys, which
    /// fix the only two addresses a refill may pay.
    pub federation_id: String,
    pub network: Network,
    pub txid: String,
    pub inputs: Vec<RefillInputSummary>,
    pub outputs: Vec<RefillOutputSummary>,
    pub total_in_grains: u64,
    pub total_out_grains: u64,
    pub fee_grains: u64,
    pub max_fee_grains: u64,
}

/// Check a Cold -> Hot refill `PartialTx` against the federation's public `federation.json`
/// before anyone signs or broadcasts it:
/// - every output must pay Hot Payout Pool index 0 or Cold Reserve index 0 (the only two
///   addresses `export-refill` uses), and at least one must pay the Hot Payout Pool. Both
///   addresses are built from the guardians' `hot_master_pk` / `cold_master_pk`, which
///   `federation_id` commits to, so an edited `federation.json` cannot redirect funds without
///   also changing the federation id shown to the operator;
/// - every input must spend a Cold Reserve address listed in `federation.json`;
/// - if `expected_federation_id` is set, `federation.json` must describe that federation;
/// - the fee must not exceed `max_fee_grains` (defaults to [`DEFAULT_MAX_REFILL_FEE_GRAINS`]).
pub fn inspect_refill(
    partial_tx: &PartialTx,
    file_cfg: &FederationFileConfig,
    expected_federation_id: Option<&Hash32>,
    max_fee_grains: Option<u64>,
) -> FedResult<RefillInspection> {
    inspect_refill_and_decode(partial_tx, file_cfg, expected_federation_id, max_fee_grains)
        .map(|(inspection, _)| inspection)
}

/// Decoded Cold Reserve public key batches from `federation.json` (`index -> guardian pks`).
type ColdPubkeyBatches = BTreeMap<u32, Vec<[u8; PK_LEN]>>;

/// [`inspect_refill`], also returning the decoded `cold_pubkey_batches` so the signer can reuse
/// them instead of decoding `federation.json` twice.
fn inspect_refill_and_decode(
    partial_tx: &PartialTx,
    file_cfg: &FederationFileConfig,
    expected_federation_id: Option<&Hash32>,
    max_fee_grains: Option<u64>,
) -> FedResult<(RefillInspection, ColdPubkeyBatches)> {
    partial_tx.validate()?;
    let (fed_id, _) = load_quorum_and_fed_id(file_cfg)?;
    if let Some(expected) = expected_federation_id {
        if *expected != fed_id {
            return Err(FedError::PolicyViolation(format!(
                "federation.json describes federation {}, not the expected {}; refusing",
                hex::encode(fed_id),
                hex::encode(expected)
            )));
        }
    }
    let network = file_cfg.network;
    let threshold = file_cfg.threshold;
    let vault_addr = |pks: Vec<[u8; PK_LEN]>| -> FedResult<(Hash32, String)> {
        let desc = MultisigDescriptor::new(threshold, pks)?;
        let addr_hash = desc.addr_hash()?;
        let address = format_address_bech32m(network, ADDR_VERSION_MULTISIG_SQISIGN_L1, &addr_hash);
        Ok((addr_hash, address))
    };
    let (hot_hash, hot_address) =
        vault_addr(file_cfg.guardians.iter().map(|g| g.hot_master_pk).collect())?;
    let (cold_change_hash, cold_change_address) = vault_addr(
        file_cfg
            .guardians
            .iter()
            .map(|g| g.cold_master_pk)
            .collect(),
    )?;

    let cold_batches = decode_pubkey_batches(&file_cfg.cold_pubkey_batches, "cold")?;
    let mut cold_index_by_hash: BTreeMap<Hash32, u32> = BTreeMap::new();
    for (&idx, pks) in &cold_batches {
        if pks.len() != file_cfg.guardians.len() {
            return Err(FedError::InvalidRequest(format!(
                "federation.json cold_pubkey_batches[{idx}] has {} keys, expected one per guardian ({})",
                pks.len(),
                file_cfg.guardians.len()
            )));
        }
        cold_index_by_hash.insert(vault_addr(pks.clone())?.0, idx);
    }

    let mut inputs = Vec::with_capacity(partial_tx.spent_inputs.len());
    let mut total_in: u64 = 0;
    for inp in &partial_tx.spent_inputs {
        let out = &inp.utxo.output;
        let address = format_address_bech32m(network, out.addr_version, &out.addr_hash);
        let cold_index = (out.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1)
            .then(|| cold_index_by_hash.get(&out.addr_hash).copied())
            .flatten()
            .ok_or_else(|| {
                FedError::PolicyViolation(format!(
                    "refill input {address} is not a Cold Reserve address of this federation"
                ))
            })?;
        total_in = total_in
            .checked_add(out.amount)
            .ok_or_else(|| FedError::InvalidRequest("refill input total overflows".into()))?;
        inputs.push(RefillInputSummary {
            address,
            cold_derivation_index: cold_index,
            amount_grains: out.amount,
        });
    }

    // Every multisig descriptor must belong to an input being spent. `PartialTx::validate` only
    // checks that each input has one, so extra descriptors would otherwise reach the signer and
    // send it into the slow fallback derivation scan looking for keys it does not need.
    let spent_hashes: BTreeSet<Hash32> = partial_tx
        .spent_inputs
        .iter()
        .map(|inp| inp.utxo.output.addr_hash)
        .collect();
    for desc in &partial_tx.multisig_descriptors {
        let addr_hash = desc.addr_hash()?;
        if !spent_hashes.contains(&addr_hash) {
            return Err(FedError::PolicyViolation(format!(
                "refill lists a multisig descriptor for {} that none of its inputs spend; refusing",
                format_address_bech32m(network, ADDR_VERSION_MULTISIG_SQISIGN_L1, &addr_hash)
            )));
        }
    }

    let mut outputs = Vec::with_capacity(partial_tx.outputs.len());
    let mut total_out: u64 = 0;
    let mut pays_hot = false;
    for out in &partial_tx.outputs {
        let address = format_address_bech32m(network, out.addr_version, &out.addr_hash);
        let role = if out.addr_version != ADDR_VERSION_MULTISIG_SQISIGN_L1 {
            None
        } else if out.addr_hash == hot_hash {
            Some(RefillOutputRole::HotPayoutPool)
        } else if out.addr_hash == cold_change_hash {
            Some(RefillOutputRole::ColdReserveChange)
        } else {
            None
        };
        let role = role.ok_or_else(|| {
            FedError::PolicyViolation(format!(
                "refill output pays {address}, which is neither this federation's Hot Payout Pool ({}) nor its Cold Reserve change address ({}); refusing",
                hot_address, cold_change_address
            ))
        })?;
        pays_hot |= role == RefillOutputRole::HotPayoutPool;
        total_out = total_out
            .checked_add(out.amount)
            .ok_or_else(|| FedError::InvalidRequest("refill output total overflows".into()))?;
        outputs.push(RefillOutputSummary {
            address,
            role,
            amount_grains: out.amount,
        });
    }
    if !pays_hot {
        return Err(FedError::PolicyViolation(format!(
            "refill does not pay this federation's Hot Payout Pool ({hot_address})"
        )));
    }

    let fee = total_in.checked_sub(total_out).ok_or_else(|| {
        FedError::InvalidRequest(format!(
            "refill outputs ({total_out} grains) exceed inputs ({total_in} grains)"
        ))
    })?;
    let max_fee = max_fee_grains.unwrap_or(DEFAULT_MAX_REFILL_FEE_GRAINS);
    if fee > max_fee {
        return Err(FedError::PolicyViolation(format!(
            "refill fee {fee} grains exceeds the limit of {max_fee} grains (raise it with --max-fee-grains only if this fee is intended)"
        )));
    }

    let inspection = RefillInspection {
        federation_id: hex::encode(fed_id),
        network,
        txid: hex::encode(partial_tx.unsigned_tx().txid()),
        inputs,
        outputs,
        total_in_grains: total_in,
        total_out_grains: total_out,
        fee_grains: fee,
        max_fee_grains: max_fee,
    };
    Ok((inspection, cold_batches))
}

/// Load `check.federation_json_path` and [`inspect_refill`] `partial_tx` against it.
fn load_and_inspect_refill(
    partial_tx: &PartialTx,
    check: &RefillCheck<'_>,
) -> FedResult<(RefillInspection, ColdPubkeyBatches)> {
    let path = check.federation_json_path;
    let file_cfg: FederationFileConfig = read_json_file(path, &path.display().to_string())?;
    inspect_refill_and_decode(
        partial_tx,
        &file_cfg,
        check.expected_federation_id.as_ref(),
        check.max_fee_grains,
    )
}

/// Parse a refill input and [`inspect_refill`] it per `check`, without touching any key material.
pub fn inspect_refill_input(
    raw_input: &str,
    check: &RefillCheck<'_>,
) -> FedResult<RefillInspection> {
    let (partial_tx, _) = parse_refill_input(raw_input)?;
    Ok(load_and_inspect_refill(&partial_tx, check)?.0)
}

/// Offline Cold Reserve refill signer: takes a `ColdRefillExport` JSON, raw `PartialTx` JSON,
/// or `xslms1:p:` QR string plus a single guardian's 64-byte hex Cold master seed (from
/// `init-guardian`'s `cold_master_seed_once_hex`) and appends that guardian's SQIsign partial
/// signature(s) across all matching Cold Reserve inputs.
///
/// The federation's public `federation.json` is required: the refill is first checked with
/// [`inspect_refill`] and nothing is signed unless it only moves this federation's Cold
/// Reserve funds into its own Hot Payout Pool (plus Cold change) for a bounded fee.
pub fn sign_refill_offline(
    raw_input: &str,
    cold_seed_hex: &str,
    check: &RefillCheck<'_>,
    max_scan_index: u32,
) -> FedResult<RefillSignOutput> {
    let (mut partial_tx, hint_indices) = parse_refill_input(raw_input)?;
    let (inspection, cold_batches) = load_and_inspect_refill(&partial_tx, check)?;
    let cold_seed = decode_cold_seed_hex(cold_seed_hex)?;

    let (added_signatures, matched_descriptors) = sign_cold_refill_partial_tx(
        &mut partial_tx,
        &cold_seed,
        &hint_indices,
        Some(&cold_batches),
        max_scan_index,
    )?;
    let txid = hex::encode(partial_tx.unsigned_tx().txid());
    let (progress, ready_to_finalize) = format_progress(&partial_tx)?;
    Ok(RefillSignOutput {
        txid,
        added_signatures,
        matched_descriptors,
        ready_to_finalize,
        progress,
        inspection,
        partial_tx,
    })
}

/// Offline Cold Reserve refill combiner: merges partial SQIsign signatures from one or more
/// `PartialTx` / `ColdRefillExport` / `xslms1:p:` files for the same unsigned refill transaction.
pub fn combine_refill_offline(raw_inputs: &[String]) -> FedResult<RefillCombineOutput> {
    let first = raw_inputs.first().ok_or_else(|| {
        FedError::InvalidRequest("at least one refill input file is required".into())
    })?;
    let (mut combined, _) = parse_refill_input(first)?;
    // Re-validate signatures present in the first file by merging into an empty clone of itself.
    let mut verified = PartialTx {
        spent_inputs: combined.spent_inputs.clone(),
        outputs: combined.outputs.clone(),
        multisig_descriptors: combined.multisig_descriptors.clone(),
        signatures: Vec::new(),
    };
    let mut merged_signatures = verified.merge_signatures(&combined)?;
    combined = verified;

    for raw in &raw_inputs[1..] {
        let (other, _) = parse_refill_input(raw)?;
        merged_signatures += combined.merge_signatures(&other)?;
    }
    let txid = hex::encode(combined.unsigned_tx().txid());
    let (progress, ready_to_finalize) = format_progress(&combined)?;
    Ok(RefillCombineOutput {
        txid,
        merged_signatures,
        ready_to_finalize,
        progress,
        partial_tx: combined,
    })
}

/// Finalize a `>= M`-signed Cold -> Hot refill `PartialTx` into a canonical Scruple L1
/// `Transaction`, verify all `TxAuth` signatures against the transaction sighash, and optionally
/// broadcast it to L1 via `rpc`.
pub fn finalize_and_broadcast_refill<R: ScrupleL1Rpc>(
    raw_input: &str,
    check: &RefillCheck<'_>,
    rpc: Option<&R>,
) -> FedResult<RefillBroadcastOutput> {
    let (partial_tx, _) = parse_refill_input(raw_input)?;
    load_and_inspect_refill(&partial_tx, check)?;
    let tx = partial_tx.finalize()?;
    let sh = partial_tx.sighash()?;
    for entry in &tx.auth {
        entry.validate_structure()?;
        entry.verify_signatures(&sh)?;
    }
    let raw = tx.to_bytes();
    let txid = hex::encode(tx.txid());
    let broadcast = if let Some(rpc_client) = rpc {
        rpc_client.submit_tx(&tx, false)?;
        true
    } else {
        false
    };
    Ok(RefillBroadcastOutput {
        txid,
        raw_tx_hex: hex::encode(&raw),
        raw_tx_bytes: raw.len(),
        broadcast,
    })
}
