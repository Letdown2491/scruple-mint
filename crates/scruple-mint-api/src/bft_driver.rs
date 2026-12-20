//! v0.2 Distributed Multi-Server 2-Phase BFT Peer Coordinator & HTTP Driver (`3M > 2N`).
//!
//! Coordinates ML-DSA-65 authenticated, replay-protected guardian-to-guardian HTTP RPCs:
//! - Leader forwarding (`POST /internal/v1/bft/forward`) lock-free across network calls (M3)
//!   with quorum-verified view-change failover (`POST /internal/v1/bft/view-change`, `>= M` votes,
//!   bounded `MAX_VIEW_JUMP`, `VerifiedHighQc` re-proposal — C2);
//! - 2-Phase Byzantine-Safe Commit (`Prepare` -> `PrepareQc` -> `Commit` -> `CommitQc` ->
//!   `FinalizeCommitQc`) with early-break quorum fan-out (M4), Phase-2 retry without
//!   double-proposing (H5), and off-runtime `spawn_blocking` ML-DSA-65 crypto (M1);
//! - Multi-peer fallback catch-up replay (`GET /internal/v1/bft/log`, H2 + M5 byte budget);
//! - Byzantine-resilient L1 deposit consensus (`GET /internal/v1/bft/deposit-obs`, H3);
//! - `O(active)` distributed melt batching (`list_active_melt_batches`, M2), WAL `get_tx`
//!   reconciliation + distributed anti-zombie timeout recovery (`ProposeAntiZombieSweep` ->
//!   partial SQIsign sweep -> `RefundMeltBatch`, C3);
//! - Epoch-bound BFT median consensus clock advancement (`GET /internal/v1/bft/clock-sample`, C4).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use rand::rngs::OsRng;
use rand::RngCore;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinSet;

use scruple_cash_core::{
    GuardianSignature, Hash32, MeltQuoteRequest, MintQuote, MintQuoteRequest, MintQuoteState,
};
use scruple_mint_fed::{
    b64_bytes, bft_msg_digest, clock_sample_digest, verify_view_change_quorum, BftAction,
    BftActionOutcome, BftLogEntry, BftProposal, BftReplicaState, CommitQc, CommitVote,
    ConsensusClock, DepositObservation, FastConfReorgObservation, FedError, FedResult,
    FederationEngine, GovernanceActionKind, GovernanceCert, GuardianQuorum, MeltBatchState,
    MeltPartialSig, PreCommitQc, PreCommitRequest, PreCommitVote, PrepareQc, PrepareVote,
    ScrupleL1Rpc, StarkVerifier, StoredMeltBatch, Transaction, TxConfirmObservation,
    VerifiedHighQc, ViewChangeMsg, DEFAULT_MAX_DEPOSIT_OBS_PER_POLL, MAX_VIEW_JUMP,
};

use crate::error::{codes, ErrorBody};
use crate::peer_router::{DEFAULT_PEER_MAX_BODY_BYTES, HEADER_BFT_LOG_EARLIEST_SEQ};

/// Sub-tags for peer HTTP envelopes inside `DOMAIN_BFT_MSG` (`scruple-ecash-bft-msg-v1`),
/// disjoint from `scruple-mint-fed`'s `0x01..=0x09` protocol tags.
pub const PEER_TAG_FORWARD: u8 = 0x21;
pub const PEER_TAG_TX_OBS_REQ: u8 = 0x23;
pub const PEER_TAG_MELT_SIG_REQ: u8 = 0x24;
pub const PEER_TAG_AUTH_HEADER: u8 = 0x25;

/// Peer authentication header names for authenticated GET `/internal/v1/bft/*` routes (C4).
pub const HEADER_BFT_GUARDIAN_ID: &str = "x-bft-guardian-id";
pub const HEADER_BFT_TIMESTAMP: &str = "x-bft-timestamp";
pub const HEADER_BFT_NONCE: &str = "x-bft-nonce";
pub const HEADER_BFT_SIG: &str = "x-bft-sig";

/// Maximum accepted clock skew / replay window for peer HTTP requests (`±60s`, C4).
pub const PEER_REPLAY_WINDOW_SECS: u64 = 60;

/// Maximum tracked unexpired replay nonces in memory (bounded against memory DoS; fails closed
/// instead of evicting unexpired entries, H-02).
const MAX_REPLAY_CACHE_ENTRIES: usize = 16_384;

/// Maximum tracked unexpired replay nonces per sender guardian ID so one compromised or buggy
/// guardian cannot saturate the global cache and starve honest peers (H-02).
const MAX_REPLAY_CACHE_ENTRIES_PER_GUARDIAN: usize = 4_096;

/// Maximum validated Phase-1 `BftProposal`s cached in memory per guardian so Phases 2 & 3
/// (`PreCommit` and `Commit`) can omit re-transmitting the 60 KB STARK proof over the peer mesh.
const MAX_CACHED_PROPOSALS: usize = 64;

/// Default peer TCP connect timeout (fast failure on offline/blackholed hosts, M4).
pub const DEFAULT_PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Default peer full HTTP request timeout (kept for API compatibility).
pub const DEFAULT_PEER_TIMEOUT: Duration = Duration::from_secs(10);

/// Default timeout for follower-to-leader `POST /internal/v1/bft/forward` requests (H5: decoupled
/// from short sub-RPC timeouts so a single tarpit peer cannot stall client writes).
pub const DEFAULT_FORWARD_TIMEOUT: Duration = Duration::from_secs(15);

/// Default short timeout for peer fan-out sub-RPCs (`sync`, `clock-sample`, `tx-obs`, `prepare`,
/// `pre-commit`, `commit`, `view-change`, H5).
pub const DEFAULT_SUB_RPC_TIMEOUT: Duration = Duration::from_secs(2);

/// Default timeout for peer `GET /internal/v1/bft/deposit-obs` fan-out (allows L1 RPC scan +
/// bounded ML-DSA-65 observation signing without starving deposit consensus, #3).
pub const DEFAULT_DEPOSIT_OBS_TIMEOUT: Duration = Duration::from_secs(10);

/// Default inactivity threshold after which followers initiate a watchdog view-change if no BFT
/// epoch progress is observed from the current leader (H5). Sized comfortably above the worst-case
/// idle observation window (`DEFAULT_CLOCK_MAX_LAG_SECS` + leader `l1_sync` + follower `l1_sync`,
/// ~50s at defaults) so quiet clusters pulsing idle `AdvanceClock` heartbeats never trigger
/// spurious view-changes, while client-forwarded requests still fail over immediately on timeouts.
pub const DEFAULT_LEADER_INACTIVITY_TIMEOUT: Duration = Duration::from_secs(90);

/// Default maximum lag (seconds) between wall-clock time and BFT consensus `epoch_timestamp`
/// before the distributed L1 sync loop interleaves `AdvanceClock` ahead of L1 state work.
pub const DEFAULT_CLOCK_MAX_LAG_SECS: u64 = 30;

/// Default log page entry limit during catch-up synchronization.
pub const DEFAULT_LOG_SYNC_BATCH: usize = 100;

/// Maximum JSON byte budget per `GET /internal/v1/bft/log` response (`2 MiB`, M5).
pub const DEFAULT_LOG_SYNC_MAX_BYTES: usize = 2 * 1024 * 1024;

/// Maximum time to wait for Phase-3 `commit-qc` fan-out before detaching slow/blackholed peers.
const FINALIZE_FANOUT_GRACE: Duration = Duration::from_millis(250);

/// Maximum Phase-2 Commit broadcast retries once the leader has committed locally (H5).
const MAX_PHASE2_COMMIT_RETRIES: usize = 5;

/// Read a peer HTTP JSON response body strictly bounded to `max_bytes` BEFORE deserializing (#6),
/// preventing a Byzantine peer from exhausting memory via an unbounded response stream.
async fn read_bounded_json<T: DeserializeOwned>(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<T, String> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(format!(
                "peer response Content-Length {len} exceeds {max_bytes}-byte cap"
            ));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("peer body read error: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("peer response body exceeds {max_bytes}-byte cap"));
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).map_err(|e| format!("peer JSON decode error: {e}"))
}

async fn read_bounded_text(mut resp: reqwest::Response, max_bytes: usize) -> String {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let rem = max_bytes.saturating_sub(buf.len());
        if rem == 0 {
            break;
        }
        let take = chunk.len().min(rem);
        buf.extend_from_slice(&chunk[..take]);
        if take < chunk.len() {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn encode_json_bytes<T: Serialize>(val: &T) -> Bytes {
    Bytes::from(serde_json::to_vec(val).expect("peer JSON serialization is infallible"))
}

async fn post_peer_authed_json_bytes<T: DeserializeOwned>(
    client: &reqwest::Client,
    endpoint: &str,
    headers: HeaderMap,
    body: Bytes,
    timeout: Duration,
) -> Option<T> {
    let resp = client
        .post(endpoint)
        .timeout(timeout)
        .headers(headers)
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    read_bounded_json::<T>(resp, DEFAULT_PEER_MAX_BODY_BYTES)
        .await
        .ok()
}

struct FallbackAuthContext<R: ScrupleL1Rpc, V: StarkVerifier> {
    engine: Arc<FederationEngine<R, V>>,
    local_id: u8,
    target_gid: u8,
    path: &'static str,
    body: Bytes,
}

async fn post_peer_authed_json_with_404_fallback<T, R, V>(
    client: &reqwest::Client,
    endpoint: &str,
    primary_headers: HeaderMap,
    primary: Bytes,
    fallback: Option<FallbackAuthContext<R, V>>,
    timeout: Duration,
) -> Option<T>
where
    T: DeserializeOwned,
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let mut resp = client
        .post(endpoint)
        .timeout(timeout)
        .headers(primary_headers)
        .header(CONTENT_TYPE, "application/json")
        .body(primary)
        .send()
        .await
        .ok()?;
    if let Some(fb) = fallback {
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            let fb_body = fb.body.clone();
            let fb_headers = tokio::task::spawn_blocking(move || {
                build_signed_peer_auth_headers(
                    &fb.engine.federation_id(),
                    fb.local_id,
                    fb.target_gid,
                    "POST",
                    fb.path,
                    &fb_body,
                    |digest| fb.engine.quorum().sign_local_digest(digest),
                )
            })
            .await
            .ok()?
            .ok()?;
            resp = client
                .post(endpoint)
                .timeout(timeout)
                .headers(fb_headers)
                .header(CONTENT_TYPE, "application/json")
                .body(fb.body)
                .send()
                .await
                .ok()?;
        }
    }
    if !resp.status().is_success() {
        return None;
    }
    read_bounded_json::<T>(resp, DEFAULT_PEER_MAX_BODY_BYTES)
        .await
        .ok()
}

async fn get_peer_authed_json<T: DeserializeOwned>(
    client: &reqwest::Client,
    endpoint: &str,
    headers: HeaderMap,
    timeout: Duration,
) -> Option<T> {
    let resp = client
        .get(endpoint)
        .timeout(timeout)
        .headers(headers)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    read_bounded_json::<T>(resp, DEFAULT_PEER_MAX_BODY_BYTES)
        .await
        .ok()
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_nonce16() -> [u8; 16] {
    let mut n = [0u8; 16];
    OsRng.fill_bytes(&mut n);
    n
}

fn write_peer_header_prefix(
    buf: &mut Vec<u8>,
    federation_id: &Hash32,
    guardian_id: u8,
    timestamp_unix: u64,
    nonce: &[u8; 16],
) {
    buf.extend_from_slice(federation_id);
    buf.push(guardian_id);
    buf.extend_from_slice(&timestamp_unix.to_le_bytes());
    buf.extend_from_slice(nonce);
}

fn required_header_str<'a>(headers: &'a HeaderMap, name: &str) -> FedResult<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| FedError::Quorum(format!("missing {name} header")))
}

/// Compute the canonical BLAKE3 digest of a peer HTTP request body (empty slice for GET).
pub fn peer_body_hash(body: &[u8]) -> Hash32 {
    *blake3::hash(body).as_bytes()
}

/// Compute canonical ML-DSA-65 digest for authenticated peer HTTP headers (`x-bft-*`, C4).
///
/// Binds `federation_id`, sender `guardian_id`, recipient `target_guardian_id` (preventing
/// cross-peer replay), `timestamp_unix`, 16-byte `nonce`, HTTP `method`, `path_and_query`, and
/// `body_hash` (`blake3(body)`) so every peer GET and POST request is sender-authenticated,
/// body-integrity-protected, target-bound, and replay-protected.
#[allow(clippy::too_many_arguments)]
pub fn peer_auth_header_digest(
    federation_id: &Hash32,
    guardian_id: u8,
    target_guardian_id: u8,
    timestamp_unix: u64,
    nonce: &[u8; 16],
    method: &str,
    path_and_query: &str,
    body_hash: &Hash32,
) -> Hash32 {
    let mut buf =
        Vec::with_capacity(32 + 1 + 1 + 8 + 16 + 4 + method.len() + 4 + path_and_query.len() + 32);
    buf.extend_from_slice(federation_id);
    buf.push(guardian_id);
    buf.push(target_guardian_id);
    buf.extend_from_slice(&timestamp_unix.to_le_bytes());
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(&(method.len() as u32).to_le_bytes());
    buf.extend_from_slice(method.as_bytes());
    buf.extend_from_slice(&(path_and_query.len() as u32).to_le_bytes());
    buf.extend_from_slice(path_and_query.as_bytes());
    buf.extend_from_slice(body_hash);
    bft_msg_digest(PEER_TAG_AUTH_HEADER, &buf)
}

/// Build ML-DSA-65 signed `x-bft-*` authentication headers for a peer HTTP request from a
/// precomputed `body_hash`.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_peer_auth_headers_from_hash<F>(
    federation_id: &Hash32,
    local_id: u8,
    target_guardian_id: u8,
    method: &str,
    path_and_query: &str,
    body_hash: &Hash32,
    sign_digest: F,
) -> FedResult<HeaderMap>
where
    F: FnOnce(&Hash32) -> FedResult<GuardianSignature>,
{
    let ts = unix_now_secs();
    let nonce = random_nonce16();
    let digest = peer_auth_header_digest(
        federation_id,
        local_id,
        target_guardian_id,
        ts,
        &nonce,
        method,
        path_and_query,
        body_hash,
    );
    let sig_hex = hex::encode(sign_digest(&digest)?.signature);
    let mut headers = HeaderMap::with_capacity(4);
    headers.insert(
        HeaderName::from_static(HEADER_BFT_GUARDIAN_ID),
        HeaderValue::from(u16::from(local_id)),
    );
    headers.insert(
        HeaderName::from_static(HEADER_BFT_TIMESTAMP),
        HeaderValue::from(ts),
    );
    headers.insert(
        HeaderName::from_static(HEADER_BFT_NONCE),
        HeaderValue::from_str(&hex::encode(nonce))
            .map_err(|e| FedError::InvalidRequest(e.to_string()))?,
    );
    headers.insert(
        HeaderName::from_static(HEADER_BFT_SIG),
        HeaderValue::from_str(&sig_hex).map_err(|e| FedError::InvalidRequest(e.to_string()))?,
    );
    Ok(headers)
}

/// Build ML-DSA-65 signed `x-bft-*` authentication headers for a peer HTTP request.
pub fn build_signed_peer_auth_headers<F>(
    federation_id: &Hash32,
    local_id: u8,
    target_guardian_id: u8,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    sign_digest: F,
) -> FedResult<HeaderMap>
where
    F: FnOnce(&Hash32) -> FedResult<GuardianSignature>,
{
    let body_hash = peer_body_hash(body);
    build_signed_peer_auth_headers_from_hash(
        federation_id,
        local_id,
        target_guardian_id,
        method,
        path_and_query,
        &body_hash,
        sign_digest,
    )
}

/// Bounded, fail-closed in-memory replay cache rejecting duplicate `(guardian_id, nonce)` pairs
/// within `±PEER_REPLAY_WINDOW_SECS` (C4 + H-02).
///
/// Entries are indexed by `(timestamp_unix, guardian_id, nonce)` so pruning strictly expired
/// entries (`timestamp_unix + PEER_REPLAY_WINDOW_SECS < now_unix`) runs in `O(k log n)`.
/// **NEVER evicts unexpired entries**: if the per-guardian or global capacity is full of
/// unexpired nonces, new requests fail closed with `FedError::PolicyViolation` rather than
/// dropping active replay protection.
#[derive(Debug)]
pub struct ReplayCache {
    seen: BTreeMap<(u8, [u8; 16]), u64>,
    by_ts: BTreeSet<(u64, u8, [u8; 16])>,
    per_guardian: BTreeMap<u8, usize>,
    max_total: usize,
    max_per_guardian: usize,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::with_limits(
            MAX_REPLAY_CACHE_ENTRIES,
            MAX_REPLAY_CACHE_ENTRIES_PER_GUARDIAN,
        )
    }
}

impl ReplayCache {
    /// Construct a `ReplayCache` with explicit global and per-guardian unexpired entry caps.
    pub fn with_limits(max_total: usize, max_per_guardian: usize) -> Self {
        Self {
            seen: BTreeMap::new(),
            by_ts: BTreeSet::new(),
            per_guardian: BTreeMap::new(),
            max_total: max_total.max(1),
            max_per_guardian: max_per_guardian.max(1),
        }
    }

    /// Number of currently tracked nonces.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether no nonces are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Evict ONLY entries strictly past their replay acceptance window (`ts + PEER_REPLAY_WINDOW_SECS < now_unix`).
    /// An entry is never removed while it could still pass `precheck` at `now_unix`.
    fn prune_expired(&mut self, now_unix: u64) {
        let min_live_ts = now_unix.saturating_sub(PEER_REPLAY_WINDOW_SECS);
        while let Some(&(ts, gid, nonce)) = self.by_ts.first() {
            if ts >= min_live_ts {
                break;
            }
            self.by_ts.remove(&(ts, gid, nonce));
            if self.seen.remove(&(gid, nonce)).is_some() {
                if let Some(cnt) = self.per_guardian.get_mut(&gid) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        self.per_guardian.remove(&gid);
                    }
                }
            }
        }
    }

    /// Read-only timestamp-window and duplicate-nonce pre-check executed BEFORE ML-DSA-65
    /// verification. Never mutates `seen`, so forged unauthenticated nonces cannot poison the
    /// cache while stale or already-replayed requests are rejected with zero crypto work.
    pub fn precheck(
        &self,
        guardian_id: u8,
        timestamp_unix: u64,
        nonce: [u8; 16],
        now_unix: u64,
    ) -> FedResult<()> {
        let skew = now_unix.abs_diff(timestamp_unix);
        if skew > PEER_REPLAY_WINDOW_SECS {
            return Err(FedError::Quorum(format!(
                "peer request timestamp {timestamp_unix} outside ±{PEER_REPLAY_WINDOW_SECS}s replay window (now={now_unix})"
            )));
        }
        if self.seen.contains_key(&(guardian_id, nonce)) {
            return Err(FedError::Quorum(format!(
                "replayed peer request nonce from guardian {guardian_id}"
            )));
        }
        Ok(())
    }

    /// Validate timestamp freshness (`|now - ts| <= PEER_REPLAY_WINDOW_SECS`) and ensure
    /// `(guardian_id, nonce)` has not already been seen; prunes strictly expired entries and
    /// fails closed (NEVER evicts unexpired nonces) if per-guardian or global capacity is full.
    pub fn check_and_record(
        &mut self,
        guardian_id: u8,
        timestamp_unix: u64,
        nonce: [u8; 16],
        now_unix: u64,
    ) -> FedResult<()> {
        self.precheck(guardian_id, timestamp_unix, nonce, now_unix)?;

        let guardian_count = self.per_guardian.get(&guardian_id).copied().unwrap_or(0);
        if self.seen.len() >= self.max_total || guardian_count >= self.max_per_guardian {
            self.prune_expired(now_unix);
        }

        let guardian_count_after = self.per_guardian.get(&guardian_id).copied().unwrap_or(0);
        if guardian_count_after >= self.max_per_guardian {
            return Err(FedError::PolicyViolation(format!(
                "peer replay cache per-guardian capacity reached for guardian {guardian_id} ({guardian_count_after}/{}); refusing to evict unexpired nonces",
                self.max_per_guardian
            )));
        }
        if self.seen.len() >= self.max_total {
            return Err(FedError::PolicyViolation(format!(
                "peer replay cache global capacity reached ({}/{}); refusing to evict unexpired nonces",
                self.seen.len(),
                self.max_total
            )));
        }

        let key = (guardian_id, nonce);
        self.seen.insert(key, timestamp_unix);
        self.by_ts.insert((timestamp_unix, guardian_id, nonce));
        *self.per_guardian.entry(guardian_id).or_insert(0) += 1;
        Ok(())
    }
}

/// ML-DSA-65 authenticated, replay-protected request forwarded from a follower guardian to the
/// current expected leader (`POST /internal/v1/bft/forward`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardActionRequest {
    pub federation_id: Hash32,
    pub from_guardian_id: u8,
    /// Minimum view the leader should propose at (must be backed by `view_change_msgs` when `> 0`).
    #[serde(default)]
    pub min_view: u64,
    /// Unix timestamp (seconds) enforced within `±PEER_REPLAY_WINDOW_SECS` (C4).
    pub timestamp_unix: u64,
    /// 16-byte random anti-replay nonce (C4).
    pub nonce: [u8; 16],
    /// Quorum-verified `ViewChangeMsg` proof backing `min_view > 0` (C2).
    #[serde(default)]
    pub view_change_msgs: Vec<ViewChangeMsg>,
    pub action: BftAction,
    #[serde(with = "b64_bytes")]
    pub sig: Vec<u8>,
}

impl ForwardActionRequest {
    pub fn digest(&self) -> Hash32 {
        let action_json =
            serde_json::to_vec(&self.action).expect("BftAction serialization is infallible");
        let mut buf = Vec::with_capacity(32 + 1 + 8 + 8 + 16 + 4 + action_json.len());
        buf.extend_from_slice(&self.federation_id);
        buf.push(self.from_guardian_id);
        buf.extend_from_slice(&self.min_view.to_le_bytes());
        buf.extend_from_slice(&self.timestamp_unix.to_le_bytes());
        buf.extend_from_slice(&self.nonce);
        buf.extend_from_slice(&(action_json.len() as u32).to_le_bytes());
        buf.extend_from_slice(&action_json);
        bft_msg_digest(PEER_TAG_FORWARD, &buf)
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.from_guardian_id, &self.digest(), &self.sig)
    }
}

/// Phase-3 Commit request carrying an optional `BftProposal` (omitted when the target peer
/// already received and cached the proposal in Phase 1/2), verified Phase-1 `PrepareQc`,
/// and verified Phase-2 `PreCommitQc` proving `>= M` guardians durably locked in `redb` (C1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal: Option<BftProposal>,
    pub prepare_qc: PrepareQc,
    pub pre_commit_qc: PreCommitQc,
}

/// Phase-3 Finalize request broadcasting the assembled `$M$-of-$N$` `CommitQc` so every peer
/// persists complete ML-DSA-65 `EpochAttestation` signatures in its local `redb`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinalizeCommitQcRequest {
    pub federation_id: Hash32,
    pub epoch_seq: u64,
    pub commit_qc: CommitQc,
}

/// Authenticated, replay-protected peer request asking a guardian to inspect its local L1 node
/// for `txids`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxObsRequest {
    pub federation_id: Hash32,
    pub from_guardian_id: u8,
    pub timestamp_unix: u64,
    pub nonce: [u8; 16],
    pub txids: Vec<Hash32>,
    #[serde(with = "b64_bytes")]
    pub sig: Vec<u8>,
}

impl TxObsRequest {
    pub fn digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 1 + 8 + 16 + 4 + self.txids.len() * 32);
        write_peer_header_prefix(
            &mut buf,
            &self.federation_id,
            self.from_guardian_id,
            self.timestamp_unix,
            &self.nonce,
        );
        buf.extend_from_slice(&(self.txids.len() as u32).to_le_bytes());
        for txid in &self.txids {
            buf.extend_from_slice(txid);
        }
        bft_msg_digest(PEER_TAG_TX_OBS_REQ, &buf)
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.from_guardian_id, &self.digest(), &self.sig)
    }
}

/// Authenticated, replay-protected peer request asking a guardian to produce its single-key
/// SQIsign partial signature for a BFT-committed melt batch or anti-zombie invalidation sweep.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeltSigRequest {
    pub federation_id: Hash32,
    pub from_guardian_id: u8,
    pub timestamp_unix: u64,
    pub nonce: [u8; 16],
    pub batch_id: String,
    /// When `true`, requests `sign_local_anti_zombie_sweep(&batch_id)` instead of `sign_local_melt_batch`.
    #[serde(default)]
    pub is_anti_zombie: bool,
    #[serde(with = "b64_bytes")]
    pub sig: Vec<u8>,
}

impl MeltSigRequest {
    pub fn digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 1 + 8 + 16 + 1 + 4 + self.batch_id.len());
        write_peer_header_prefix(
            &mut buf,
            &self.federation_id,
            self.from_guardian_id,
            self.timestamp_unix,
            &self.nonce,
        );
        buf.push(u8::from(self.is_anti_zombie));
        buf.extend_from_slice(&(self.batch_id.len() as u32).to_le_bytes());
        buf.extend_from_slice(self.batch_id.as_bytes());
        bft_msg_digest(PEER_TAG_MELT_SIG_REQ, &buf)
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.from_guardian_id, &self.digest(), &self.sig)
    }
}

/// Epoch-bound signed wall-clock sample returned by `GET /internal/v1/bft/clock-sample` (C4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClockSampleResponse {
    pub epoch_seq: u64,
    pub guardian_id: u8,
    pub timestamp_unix: u64,
    #[serde(with = "b64_bytes")]
    pub sig: Vec<u8>,
}

/// Response returned by `POST /internal/v1/bft/view-change` (C2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewChangeResponse {
    pub accepted: bool,
    pub current_epoch_seq: u64,
    pub current_view: u64,
    pub ack: ViewChangeMsg,
}

/// Summary of a `tick_distributed_deposits` pass.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DistributedDepositReport {
    pub quotes_confirmed: usize,
    pub cold_balance_grains: u64,
    pub hot_balance_grains: u64,
}

/// Summary of a `tick_distributed_melts` pass.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DistributedMeltReport {
    pub batches_proposed: usize,
    pub batches_broadcast: usize,
    pub batches_confirmed: usize,
    pub batches_invalidating: usize,
    pub batches_refunded: usize,
}

/// Summary of a single leader pass in the distributed L1 sync background loop.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DistributedSyncTickReport {
    pub clock_advanced_to: Option<u64>,
    pub deposits_confirmed: usize,
    pub melts_proposed: usize,
    pub melts_broadcast: usize,
    pub melts_confirmed: usize,
}

/// Tracked in-memory view state for the next uncommitted `epoch_seq` (advanced ONLY on `>= M`
/// verified `ViewChangeMsg`s!).
#[derive(Debug, Clone, Default)]
struct LocalViewState {
    epoch_seq: u64,
    view: u64,
    /// Highest verified `PrepareQc` carried by the `>= M` view-change quorum that advanced `view`.
    high_qc: Option<VerifiedHighQc>,
}

enum ForwardResult {
    Outcome(Box<BftActionOutcome>),
    RemoteRejected(FedError),
    LeaderUnavailable(String),
}

/// Tracks epoch progress and stalled leaders so a censoring leader answering `200 OK` on
/// `/clock-sample` cannot veto view-changes when `/forward` or epoch progress stalls (H5).
#[derive(Debug, Clone)]
struct LeaderProgressState {
    last_epoch_seq: u64,
    last_progress_at: Instant,
    stalled_views: BTreeMap<(u64, u64), Instant>,
    last_lazy_sync_at: Option<Instant>,
}

impl Default for LeaderProgressState {
    fn default() -> Self {
        Self {
            last_epoch_seq: 0,
            last_progress_at: Instant::now(),
            stalled_views: BTreeMap::new(),
            last_lazy_sync_at: None,
        }
    }
}

/// Bounded FIFO cache of recent Phase-1 verified `BftProposal`s keyed by `proposal_hash`.
/// Stored behind `Arc` so followers never clone 60 KB STARK proposals across Phase 1/2/3.
#[derive(Debug, Default)]
struct ProposalCache {
    entries: VecDeque<(Hash32, Arc<BftProposal>)>,
}

impl ProposalCache {
    fn insert(&mut self, hash: Hash32, proposal: Arc<BftProposal>) {
        if self.entries.iter().any(|(h, _)| h == &hash) {
            return;
        }
        if self.entries.len() >= MAX_CACHED_PROPOSALS {
            self.entries.pop_front();
        }
        self.entries.push_back((hash, proposal));
    }

    fn get(&self, hash: &Hash32) -> Option<Arc<BftProposal>> {
        self.entries
            .iter()
            .rev()
            .find(|(h, _)| h == hash)
            .map(|(_, p)| Arc::clone(p))
    }
}

/// Pre-parsed `x-bft-*` request header fields returned by
/// [`DistributedBftDriver::parse_and_precheck_peer_auth_headers`].
pub(crate) struct ParsedPeerAuthHeaders {
    pub guardian_id: u8,
    pub timestamp_unix: u64,
    pub nonce: [u8; 16],
    pub sig_bytes: Vec<u8>,
}

/// v0.2 Distributed Multi-Server BFT Peer Coordinator & HTTP Driver.
pub struct DistributedBftDriver<R: ScrupleL1Rpc, V: StarkVerifier> {
    engine: Arc<FederationEngine<R, V>>,
    peer_urls: BTreeMap<u8, String>,
    http: reqwest::Client,
    sub_rpc_timeout: Duration,
    forward_timeout: Duration,
    leader_inactivity_timeout: Duration,
    /// Serializes local leader proposals ONLY (never held across `forward_to_leader`, M3!).
    commit_lock: AsyncMutex<()>,
    view_state: StdMutex<LocalViewState>,
    view_change_votes: StdMutex<BTreeMap<(u64, u64), BTreeMap<u8, ViewChangeMsg>>>,
    replay_cache: StdMutex<ReplayCache>,
    progress_state: StdMutex<LeaderProgressState>,
    proposal_cache: StdMutex<ProposalCache>,
}

impl<R, V> DistributedBftDriver<R, V>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    /// Construct a new `DistributedBftDriver` over a single-key `FederationEngine` and the
    /// complete `guardian_id -> peer_url` map (normalized with trailing slashes stripped).
    pub fn new(
        engine: Arc<FederationEngine<R, V>>,
        peer_urls: BTreeMap<u8, String>,
        peer_timeout: Option<Duration>,
    ) -> FedResult<Self> {
        let _local_id = engine.quorum().local_guardian_id().ok_or_else(|| {
            FedError::Quorum(
                "DistributedBftDriver requires a local guardian ML-DSA-65 keypair".into(),
            )
        })?;
        let normalized: BTreeMap<u8, String> = peer_urls
            .into_iter()
            .map(|(gid, u)| (gid, u.trim_end_matches('/').to_string()))
            .collect();
        // H5: Decouple `forward_timeout` (15s default) from short `sub_rpc_timeout` (<= 2s) so
        // a 3-phase BFT round (Prepare + PreCommit + Commit + Finalize) never times out on
        // `/forward` while individual peer sub-RPCs fail fast on tarpit/blackholed guardians.
        let sub_rpc_timeout = peer_timeout
            .map(|t| t.min(DEFAULT_SUB_RPC_TIMEOUT))
            .unwrap_or(DEFAULT_SUB_RPC_TIMEOUT);
        let forward_timeout = peer_timeout
            .map(|t| {
                t.saturating_mul(5)
                    .clamp(Duration::from_secs(5), DEFAULT_FORWARD_TIMEOUT)
            })
            .unwrap_or(DEFAULT_FORWARD_TIMEOUT);
        let connect_timeout = sub_rpc_timeout.min(DEFAULT_PEER_CONNECT_TIMEOUT);
        let http = reqwest::Client::builder()
            .timeout(forward_timeout.max(sub_rpc_timeout))
            .connect_timeout(connect_timeout)
            .build()
            .map_err(|e| FedError::Rpc(format!("build peer HTTP client: {e}")))?;
        let initial_seq = engine
            .bft_replica_state()
            .map(|r| r.current_epoch_seq)
            .unwrap_or(0);

        Ok(Self {
            engine,
            peer_urls: normalized,
            http,
            sub_rpc_timeout,
            forward_timeout,
            leader_inactivity_timeout: DEFAULT_LEADER_INACTIVITY_TIMEOUT,
            commit_lock: AsyncMutex::new(()),
            view_state: StdMutex::new(LocalViewState::default()),
            view_change_votes: StdMutex::new(BTreeMap::new()),
            replay_cache: StdMutex::new(ReplayCache::default()),
            progress_state: StdMutex::new(LeaderProgressState {
                last_epoch_seq: initial_seq,
                last_progress_at: Instant::now(),
                stalled_views: BTreeMap::new(),
                last_lazy_sync_at: None,
            }),
            proposal_cache: StdMutex::new(ProposalCache::default()),
        })
    }

    async fn run_blocking<T, F>(&self, f: F) -> FedResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&FederationEngine<R, V>) -> FedResult<T> + Send + 'static,
    {
        let eng = Arc::clone(&self.engine);
        tokio::task::spawn_blocking(move || f(&eng))
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))?
    }

    async fn run_blocking_ok<T, F>(&self, f: F) -> FedResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&FederationEngine<R, V>) -> T + Send + 'static,
    {
        let eng = Arc::clone(&self.engine);
        tokio::task::spawn_blocking(move || f(&eng))
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))
    }

    async fn replica_state(&self) -> FedResult<BftReplicaState> {
        self.run_blocking(|eng| eng.bft_replica_state()).await
    }

    /// Cache a verified Phase-1 `BftProposal` keyed by its `envelope_digest()` so Phases 2 & 3
    /// (`PreCommit` and `Commit`) can reference it by hash without re-sending STARK proofs.
    pub async fn cache_proposal(&self, prop_hash: Hash32, proposal: BftProposal) {
        self.cache_proposal_arc(prop_hash, Arc::new(proposal));
    }

    /// Zero-clone internal cache insert for `peer_router`.
    pub(crate) fn cache_proposal_arc(&self, prop_hash: Hash32, proposal: Arc<BftProposal>) {
        self.proposal_cache
            .lock()
            .unwrap()
            .insert(prop_hash, proposal);
    }

    /// Look up a recently cached Phase-1 `BftProposal` by its `envelope_digest()`.
    pub async fn get_cached_proposal(&self, prop_hash: &Hash32) -> Option<BftProposal> {
        self.get_cached_proposal_arc(prop_hash)
            .map(|p| (*p).clone())
    }

    /// Zero-clone internal cache lookup for `peer_router`.
    pub(crate) fn get_cached_proposal_arc(&self, prop_hash: &Hash32) -> Option<Arc<BftProposal>> {
        self.proposal_cache.lock().unwrap().get(prop_hash)
    }

    /// Override the leader-inactivity timeout used by the censoring-leader view-change watchdog (H5).
    pub fn with_leader_inactivity_timeout(mut self, timeout: Duration) -> Self {
        self.leader_inactivity_timeout = timeout;
        self
    }

    /// Debounced lazy catch-up sync (at most once per `min_interval`) used when a public gateway
    /// pre-validation sees a potentially stale local replica (`NotFound` / `InvalidAnchorRoot` /
    /// `QuoteNotPaid`) without allowing unauthenticated callers to spam peer sync (M1B + H5).
    pub async fn maybe_lazy_sync(&self, min_interval: Duration) -> usize {
        {
            let mut ps = self.progress_state.lock().unwrap();
            if let Some(last) = ps.last_lazy_sync_at {
                if last.elapsed() < min_interval {
                    return 0;
                }
            }
            ps.last_lazy_sync_at = Some(Instant::now());
        }
        self.sync_from_peers().await.unwrap_or(0)
    }

    fn note_epoch_progress(&self, epoch_seq: u64) {
        let mut ps = self.progress_state.lock().unwrap();
        if epoch_seq > ps.last_epoch_seq {
            ps.last_epoch_seq = epoch_seq;
            ps.last_progress_at = Instant::now();
            ps.stalled_views.retain(|&(seq, _), _| seq > epoch_seq);
        }
    }

    fn record_leader_stall(&self, next_seq: u64, view: u64) {
        let mut ps = self.progress_state.lock().unwrap();
        ps.stalled_views.retain(|&(seq, _), _| seq >= next_seq);
        ps.stalled_views.insert((next_seq, view), Instant::now());
    }

    fn is_leader_stalled(&self, next_seq: u64, view: u64) -> bool {
        let ps = self.progress_state.lock().unwrap();
        ps.stalled_views.contains_key(&(next_seq, view))
            || ps.last_progress_at.elapsed() >= self.leader_inactivity_timeout
    }

    /// H5 censoring-leader watchdog: if `current_epoch_seq` has not advanced past
    /// `leader_inactivity_timeout` and another guardian is currently expected leader, initiate a
    /// quorum view-change to `view + 1` (without letting `/clock-sample` `200 OK` veto failover!).
    pub async fn check_leader_watchdog(&self) -> FedResult<bool> {
        let local_id = self.local_guardian_id()?;
        let replica = self.replica_state().await?;
        self.note_epoch_progress(replica.current_epoch_seq);

        let next_seq = replica.current_epoch_seq + 1;
        let (cur_view, _) = self.effective_view(next_seq, replica.current_view);
        if self.engine.expected_leader(next_seq, cur_view) == local_id
            || !self.is_leader_stalled(next_seq, cur_view)
        {
            return Ok(false);
        }
        self.record_leader_stall(next_seq, cur_view);
        match self
            .initiate_view_change(next_seq, cur_view, cur_view + 1)
            .await
        {
            Ok((new_view, _)) => Ok(new_view > cur_view),
            Err(_) => Ok(false),
        }
    }

    pub fn engine(&self) -> &Arc<FederationEngine<R, V>> {
        &self.engine
    }

    pub fn peer_urls(&self) -> &BTreeMap<u8, String> {
        &self.peer_urls
    }

    pub fn local_guardian_id(&self) -> FedResult<u8> {
        self.engine
            .quorum()
            .local_guardian_id()
            .ok_or_else(|| FedError::Quorum("no local guardian keypair configured".into()))
    }

    fn remote_peers(&self, local_id: u8) -> Vec<(u8, String)> {
        self.peer_urls
            .iter()
            .filter(|(&gid, url)| gid != local_id && !url.is_empty())
            .map(|(&gid, url)| (gid, url.clone()))
            .collect()
    }

    fn build_auth_headers_sync(
        eng: &FederationEngine<R, V>,
        local_id: u8,
        target_guardian_id: u8,
        method: &str,
        path_and_query: &str,
        body: &[u8],
    ) -> FedResult<HeaderMap> {
        build_signed_peer_auth_headers(
            &eng.federation_id(),
            local_id,
            target_guardian_id,
            method,
            path_and_query,
            body,
            |digest| eng.quorum().sign_local_digest(digest),
        )
    }

    /// Build ML-DSA-65 signed `x-bft-*` authentication headers for a peer HTTP request targeting
    /// `target_guardian_id` (offloaded to `spawn_blocking`, C4 + M1).
    pub async fn build_peer_auth_headers(
        &self,
        target_guardian_id: u8,
        method: &str,
        path_and_query: &str,
        body: &[u8],
    ) -> FedResult<HeaderMap> {
        let local_id = self.local_guardian_id()?;
        let method = method.to_string();
        let pq = path_and_query.to_string();
        let body_vec = body.to_vec();
        self.run_blocking(move |eng| {
            Self::build_auth_headers_sync(
                eng,
                local_id,
                target_guardian_id,
                &method,
                &pq,
                &body_vec,
            )
        })
        .await
    }

    /// Batch-sign independent `x-bft-*` header sets for each target peer in `targets` (each bound
    /// to its recipient `target_guardian_id` and its own unique random 16-byte nonce!) inside a
    /// single `spawn_blocking` call to avoid `N-1` sequential pool hops.
    async fn build_peer_auth_headers_batch(
        &self,
        targets: &[u8],
        method: &str,
        path_and_query: &str,
        body: &[u8],
    ) -> FedResult<Vec<HeaderMap>> {
        let local_id = self.local_guardian_id()?;
        let targets = targets.to_vec();
        let method = method.to_string();
        let pq = path_and_query.to_string();
        let body_vec = body.to_vec();
        self.run_blocking(move |eng| {
            let mut out = Vec::with_capacity(targets.len());
            for target_gid in targets {
                out.push(Self::build_auth_headers_sync(
                    eng, local_id, target_gid, &method, &pq, &body_vec,
                )?);
            }
            Ok(out)
        })
        .await
    }

    /// Parse `x-bft-*` headers and perform a zero-crypto read-only timestamp-window + replay-cache
    /// pre-check BEFORE reading a potentially large HTTP request body or running ML-DSA-65.
    pub(crate) fn parse_and_precheck_peer_auth_headers(
        &self,
        headers: &HeaderMap,
    ) -> FedResult<ParsedPeerAuthHeaders> {
        let guardian_id: u8 = required_header_str(headers, HEADER_BFT_GUARDIAN_ID)?
            .trim()
            .parse()
            .map_err(|_| FedError::Quorum("invalid guardian id header".into()))?;
        if !self.engine.quorum().guardians.contains_key(&guardian_id) {
            return Err(FedError::Quorum(format!(
                "unknown guardian id {guardian_id} in peer auth header"
            )));
        }
        let timestamp_unix: u64 = required_header_str(headers, HEADER_BFT_TIMESTAMP)?
            .trim()
            .parse()
            .map_err(|_| FedError::Quorum("invalid timestamp header".into()))?;
        let nonce_raw = hex::decode(required_header_str(headers, HEADER_BFT_NONCE)?.trim())
            .map_err(|_| FedError::Quorum("invalid nonce hex header".into()))?;
        let nonce: [u8; 16] = nonce_raw
            .try_into()
            .map_err(|_| FedError::Quorum("nonce header must be 16 bytes".into()))?;
        let sig_bytes = hex::decode(required_header_str(headers, HEADER_BFT_SIG)?.trim())
            .map_err(|_| FedError::Quorum("invalid signature hex header".into()))?;

        self.precheck_peer_replay_nonce_sync(guardian_id, timestamp_unix, nonce)?;
        Ok(ParsedPeerAuthHeaders {
            guardian_id,
            timestamp_unix,
            nonce,
            sig_bytes,
        })
    }

    /// Finish verifying pre-parsed `x-bft-*` headers against `(method, path_and_query, body_hash)`
    /// bound to this guardian's `local_guardian_id`, then atomically record `(guardian_id, nonce)`.
    pub(crate) async fn verify_parsed_peer_auth_headers(
        &self,
        parsed: ParsedPeerAuthHeaders,
        method: &str,
        path_and_query: &str,
        body_hash: Hash32,
    ) -> FedResult<u8> {
        let ParsedPeerAuthHeaders {
            guardian_id,
            timestamp_unix,
            nonce,
            sig_bytes,
        } = parsed;
        let local_id = self.local_guardian_id()?;
        let method = method.to_string();
        let pq = path_and_query.to_string();
        // Verify signature BEFORE inserting into the replay cache so forged nonces cannot poison it.
        self.run_blocking(move |eng| {
            let digest = peer_auth_header_digest(
                &eng.federation_id(),
                guardian_id,
                local_id,
                timestamp_unix,
                &nonce,
                &method,
                &pq,
                &body_hash,
            );
            eng.quorum()
                .verify_single_sig(guardian_id, &digest, &sig_bytes)
        })
        .await?;

        self.record_peer_replay_nonce_sync(guardian_id, timestamp_unix, nonce)?;
        Ok(guardian_id)
    }

    /// Verify ML-DSA-65 `x-bft-*` authentication headers and replay nonce on an incoming peer HTTP
    /// request (GET or POST, C4 + M1).
    pub async fn verify_peer_auth_headers(
        &self,
        headers: &HeaderMap,
        method: &str,
        path_and_query: &str,
        body: &[u8],
    ) -> FedResult<u8> {
        let parsed = self.parse_and_precheck_peer_auth_headers(headers)?;
        let body_hash = peer_body_hash(body);
        self.verify_parsed_peer_auth_headers(parsed, method, path_and_query, body_hash)
            .await
    }

    /// Read-only timestamp-window + replay-cache pre-check (does not mutate the cache).
    pub(crate) fn precheck_peer_replay_nonce_sync(
        &self,
        guardian_id: u8,
        timestamp_unix: u64,
        nonce: [u8; 16],
    ) -> FedResult<()> {
        self.replay_cache.lock().unwrap().precheck(
            guardian_id,
            timestamp_unix,
            nonce,
            unix_now_secs(),
        )
    }

    /// Check timestamp window & record `(guardian_id, nonce)` in the bounded replay cache (C4).
    pub async fn record_peer_replay_nonce(
        &self,
        guardian_id: u8,
        timestamp_unix: u64,
        nonce: [u8; 16],
    ) -> FedResult<()> {
        self.record_peer_replay_nonce_sync(guardian_id, timestamp_unix, nonce)
    }

    pub(crate) fn record_peer_replay_nonce_sync(
        &self,
        guardian_id: u8,
        timestamp_unix: u64,
        nonce: [u8; 16],
    ) -> FedResult<()> {
        self.replay_cache.lock().unwrap().check_and_record(
            guardian_id,
            timestamp_unix,
            nonce,
            unix_now_secs(),
        )
    }

    fn effective_view(&self, next_seq: u64, replica_view: u64) -> (u64, Option<VerifiedHighQc>) {
        let mut vs = self.view_state.lock().unwrap();
        if vs.epoch_seq != next_seq {
            vs.epoch_seq = next_seq;
            vs.view = replica_view;
            vs.high_qc = None;
        } else if replica_view > vs.view {
            vs.view = replica_view;
        }
        (vs.view, vs.high_qc.clone())
    }

    /// Advance `view_state` ONLY after verifying a `>= M` quorum of `ViewChangeMsg`s via
    /// `verify_view_change_quorum` (C2).
    async fn apply_verified_view_change_quorum(
        &self,
        next_seq: u64,
        current_view: u64,
        new_view: u64,
        msgs: Vec<ViewChangeMsg>,
    ) -> FedResult<(u64, Option<VerifiedHighQc>)> {
        let high_qc = self
            .run_blocking(move |eng| {
                verify_view_change_quorum(
                    eng.quorum(),
                    &eng.federation_id(),
                    next_seq,
                    current_view,
                    new_view,
                    &msgs,
                )
            })
            .await?;

        let mut vs = self.view_state.lock().unwrap();
        if vs.epoch_seq < next_seq || (vs.epoch_seq == next_seq && new_view > vs.view) {
            vs.epoch_seq = next_seq;
            vs.view = new_view;
            if let Some(ref hqc) = high_qc {
                let replace = vs
                    .high_qc
                    .as_ref()
                    .map(|cur| hqc.prepare_qc.view > cur.prepare_qc.view)
                    .unwrap_or(true);
                if replace {
                    vs.high_qc = Some(hqc.clone());
                }
            }
        }
        Ok((vs.view, vs.high_qc.clone()))
    }

    /// Probe whether `leader_id`'s peer endpoint is currently reachable (TCP/HTTP liveness probe
    /// with short timeout so honest replicas refuse spurious view-change requests when the current
    /// leader is healthy, while immediately voting view-change when the leader is actually down!).
    async fn probe_leader_reachable(&self, leader_id: u8) -> bool {
        let Some(url) = self.peer_urls.get(&leader_id) else {
            return false;
        };
        let path_and_query = "/internal/v1/bft/clock-sample?epoch_seq=0";
        let Ok(headers) = self
            .build_peer_auth_headers(leader_id, "GET", path_and_query, &[])
            .await
        else {
            return false;
        };
        let endpoint = format!("{url}{path_and_query}");
        matches!(
            tokio::time::timeout(
                Duration::from_millis(600),
                self.http.get(endpoint).headers(headers).send(),
            )
            .await,
            Ok(Ok(resp)) if resp.status().is_success()
        )
    }

    /// Handle an authenticated incoming `ViewChangeMsg` from a peer guardian (C2):
    /// - Verifies signature & bounded forward jump (`new_view <= current_view + MAX_VIEW_JUMP`)
    ///   inside `spawn_blocking` (M1);
    /// - Records vote in `view_change_votes`;
    /// - NEVER advances `view_state` on a single peer's message — ONLY advances when `>= M`
    ///   distinct valid `ViewChangeMsg`s exist (`verify_view_change_quorum`);
    /// - Contributes this guardian's own `ViewChangeMsg` for `msg.new_view` ONLY when the current
    ///   leader is actually unreachable (or a `>= M` quorum already formed).
    pub async fn handle_incoming_view_change(
        &self,
        msg: ViewChangeMsg,
    ) -> FedResult<ViewChangeResponse> {
        let local_id = self.local_guardian_id()?;
        let msg_ver = msg.clone();
        let replica = self
            .run_blocking(move |eng| {
                let fed_id = eng.federation_id();
                if msg_ver.federation_id != fed_id {
                    return Err(FedError::Quorum(
                        "ViewChangeMsg federation_id mismatch".into(),
                    ));
                }
                msg_ver.verify(eng.quorum())?;
                if let (Some(locked_hash), Some(pqc)) = (
                    msg_ver.locked_proposal_hash,
                    msg_ver.locked_prepare_qc.as_ref(),
                ) {
                    if let Some(ad) = msg_ver.locked_action_digest {
                        if ad != pqc.action_digest {
                            return Err(FedError::Quorum(
                                "ViewChangeMsg locked_action_digest != locked_prepare_qc.action_digest"
                                    .into(),
                            ));
                        }
                    }
                    pqc.verify(
                        eng.quorum(),
                        &fed_id,
                        msg_ver.epoch_seq,
                        msg_ver.locked_view,
                        &locked_hash,
                        &pqc.action_digest,
                    )?;
                }
                eng.bft_replica_state()
            })
            .await?;

        let next_seq = replica.current_epoch_seq + 1;
        if msg.epoch_seq > next_seq {
            let _ = self.sync_from_peers().await;
        }

        let (cur_view, _) = self.effective_view(next_seq, replica.current_view);
        if msg.epoch_seq != next_seq {
            let ack = self
                .run_blocking(move |eng| eng.build_view_change(cur_view))
                .await?;
            return Ok(ViewChangeResponse {
                accepted: false,
                current_epoch_seq: replica.current_epoch_seq,
                current_view: cur_view,
                ack,
            });
        }

        if msg.new_view <= cur_view || msg.new_view > cur_view.saturating_add(MAX_VIEW_JUMP) {
            return Err(FedError::Quorum(format!(
                "view-change target {} outside allowed range ({cur_view}..={})",
                msg.new_view,
                cur_view.saturating_add(MAX_VIEW_JUMP)
            )));
        }

        let votes_snapshot: Vec<ViewChangeMsg> = {
            let mut votes = self.view_change_votes.lock().unwrap();
            votes.retain(|&(seq, _), _| seq >= next_seq);
            let entry = votes.entry((msg.epoch_seq, msg.new_view)).or_default();
            entry.insert(msg.sender_id, msg.clone());
            entry.values().cloned().collect()
        };

        // H5: A censoring leader's `200 OK` on `/clock-sample` MUST NOT veto view-change when
        // leader progress or `/forward` has stalled!
        let threshold = self.engine.quorum().threshold as usize;
        let current_leader = self.engine.expected_leader(next_seq, cur_view);
        let stalled = self.is_leader_stalled(next_seq, cur_view);
        let should_vote_for_new_view = votes_snapshot.len() + 1 >= threshold
            || (current_leader != local_id
                && (stalled || !self.probe_leader_reachable(current_leader).await));

        let ack_view = if should_vote_for_new_view {
            msg.new_view
        } else {
            cur_view
        };
        let ack = self
            .run_blocking(move |eng| eng.build_view_change(ack_view))
            .await?;

        let all_votes: Vec<ViewChangeMsg> = if should_vote_for_new_view {
            let mut votes = self.view_change_votes.lock().unwrap();
            let entry = votes.entry((msg.epoch_seq, msg.new_view)).or_default();
            entry.insert(local_id, ack.clone());
            entry.values().cloned().collect()
        } else {
            votes_snapshot
        };

        // Advance `view_state` STRICTLY if `>= M` distinct valid votes now exist!
        let effective_view = if all_votes.len() >= threshold {
            self.apply_verified_view_change_quorum(next_seq, cur_view, msg.new_view, all_votes)
                .await
                .map_or(cur_view, |(v, _)| v)
        } else {
            cur_view
        };

        Ok(ViewChangeResponse {
            accepted: should_vote_for_new_view,
            current_epoch_seq: replica.current_epoch_seq,
            current_view: effective_view,
            ack,
        })
    }

    /// Broadcast a signed `ViewChangeMsg` for `(next_seq, new_view)` to remote peers and advance
    /// local view ONLY upon verifying `>= M` distinct valid `ViewChangeMsg`s via
    /// `verify_view_change_quorum` (C2 + M4 early quorum break).
    async fn initiate_view_change(
        &self,
        next_seq: u64,
        current_view: u64,
        new_view: u64,
    ) -> FedResult<(u64, Vec<ViewChangeMsg>)> {
        if new_view <= current_view || new_view > current_view.saturating_add(MAX_VIEW_JUMP) {
            return Err(FedError::Quorum(format!(
                "view-change target {new_view} exceeds MAX_VIEW_JUMP ({MAX_VIEW_JUMP})"
            )));
        }
        let local_id = self.local_guardian_id()?;
        let fed_id = self.engine.federation_id();
        let threshold = self.engine.quorum().threshold as usize;
        let sub_timeout = self.sub_rpc_timeout;
        let vc_msg = self
            .run_blocking(move |eng| eng.build_view_change(new_view))
            .await?;

        let mut collected: BTreeMap<u8, ViewChangeMsg> = BTreeMap::new();
        collected.insert(local_id, vc_msg.clone());
        {
            let mut votes = self.view_change_votes.lock().unwrap();
            let entry = votes.entry((next_seq, new_view)).or_default();
            entry.insert(local_id, vc_msg.clone());
            for (&gid, m) in entry.iter() {
                collected.entry(gid).or_insert_with(|| m.clone());
            }
        }

        let body = encode_json_bytes(&vc_msg);
        let vc_path = "/internal/v1/bft/view-change";
        let peers = self.remote_peers(local_id);
        let target_gids: Vec<u8> = peers.iter().map(|(gid, _)| *gid).collect();
        let header_batch = self
            .build_peer_auth_headers_batch(&target_gids, "POST", vc_path, &body)
            .await?;
        let mut set = JoinSet::new();
        for ((_gid, url), headers) in peers.into_iter().zip(header_batch) {
            let client = self.http.clone();
            let body_c = body.clone();
            let endpoint = format!("{url}{vc_path}");
            set.spawn(async move {
                post_peer_authed_json_bytes::<ViewChangeResponse>(
                    &client,
                    &endpoint,
                    headers,
                    body_c,
                    sub_timeout,
                )
                .await
            });
        }

        while let Some(res) = set.join_next().await {
            if let Ok(Some(vc_resp)) = res {
                let ack = vc_resp.ack;
                // H4: Strictly bind `ack.federation_id == fed_id` before counting or early-breaking!
                if ack.federation_id == fed_id
                    && ack.epoch_seq == next_seq
                    && ack.new_view == new_view
                    && !collected.contains_key(&ack.sender_id)
                {
                    let ack_c = ack.clone();
                    let ok = self
                        .run_blocking_ok(move |eng| ack_c.verify(eng.quorum()).is_ok())
                        .await
                        .unwrap_or(false);
                    if ok {
                        collected.insert(ack.sender_id, ack.clone());
                        self.view_change_votes
                            .lock()
                            .unwrap()
                            .entry((next_seq, new_view))
                            .or_default()
                            .insert(ack.sender_id, ack);
                        if collected.len() >= threshold {
                            set.abort_all();
                            break;
                        }
                    }
                }
            }
        }

        let msgs: Vec<ViewChangeMsg> = collected.into_values().collect();
        if msgs.len() < threshold {
            return Err(FedError::Quorum(format!(
                "view-change to view {new_view} got only {} valid votes, need >= {threshold}",
                msgs.len()
            )));
        }

        let (advanced_view, _high_qc) = self
            .apply_verified_view_change_quorum(next_seq, current_view, new_view, msgs.clone())
            .await?;
        Ok((advanced_view, msgs))
    }

    /// If the unpaid quote cap is saturated only because the consensus clock lags real wall time
    /// past already-expired unpaid quotes, advance the distributed consensus clock in bounded
    /// steps until wall-expired quotes clear (or progress stops) before failing the request (M-02).
    async fn maybe_expire_stale_quotes_on_cap(&self, is_mint: bool) -> bool {
        const MAX_CLOCK_CATCHUP_STEPS: usize = 8;
        let mut advanced_any = false;
        let mut last_ts: Option<u64> = None;
        for _ in 0..MAX_CLOCK_CATCHUP_STEPS {
            let wall_now = unix_now_secs();
            if wall_now == 0 {
                break;
            }
            let has_expired = self
                .run_blocking(move |eng| eng.has_wall_expired_unpaid_quotes(is_mint, wall_now))
                .await
                .unwrap_or(false);
            if !has_expired {
                break;
            }
            match self.tick_distributed_clock().await.ok().flatten() {
                Some(new_ts) if last_ts.is_none_or(|prev| new_ts > prev) => {
                    advanced_any = true;
                    last_ts = Some(new_ts);
                }
                _ => break,
            }
        }
        advanced_any
    }

    /// Execute a public `CreateMintQuote` request through distributed BFT.
    pub async fn execute_create_mint_quote(
        &self,
        req: &MintQuoteRequest,
    ) -> FedResult<BftActionOutcome> {
        let req_clone = req.clone();
        let action = match self
            .run_blocking(move |eng| eng.build_create_mint_quote_action(&req_clone))
            .await
        {
            Ok(act) => act,
            Err(FedError::PolicyViolation(msg))
                if msg.contains("active unpaid") && msg.contains("cap reached") =>
            {
                if self.maybe_expire_stale_quotes_on_cap(true).await {
                    let req_retry = req.clone();
                    self.run_blocking(move |eng| eng.build_create_mint_quote_action(&req_retry))
                        .await?
                } else {
                    return Err(FedError::PolicyViolation(msg));
                }
            }
            Err(e) => return Err(e),
        };
        self.execute_action(action).await
    }

    /// Execute a public `CreateMeltQuote` request through distributed BFT.
    pub async fn execute_create_melt_quote(
        &self,
        req: MeltQuoteRequest,
    ) -> FedResult<BftActionOutcome> {
        let req_first = req.clone();
        let action = match self
            .run_blocking(move |eng| eng.build_create_melt_quote_action(req_first))
            .await
        {
            Ok(act) => act,
            Err(FedError::PolicyViolation(msg))
                if msg.contains("active unpaid") && msg.contains("cap reached") =>
            {
                if self.maybe_expire_stale_quotes_on_cap(false).await {
                    self.run_blocking(move |eng| eng.build_create_melt_quote_action(req))
                        .await?
                } else {
                    return Err(FedError::PolicyViolation(msg));
                }
            }
            Err(e) => return Err(e),
        };
        self.execute_action(action).await
    }

    /// Check local idempotency caches (`cached_mint_response`, `cached_swap_response`,
    /// `cached_melt_response`) BEFORE proposing a new BFT epoch (H4).
    async fn lookup_cached_action_outcome(
        &self,
        action: &BftAction,
    ) -> FedResult<Option<BftActionOutcome>> {
        if !matches!(
            action,
            BftAction::Mint { .. } | BftAction::Swap { .. } | BftAction::Melt { .. }
        ) {
            return Ok(None);
        }
        let act = action.clone();
        self.run_blocking(move |eng| match &act {
            BftAction::Mint { req } => Ok(eng
                .cached_mint_response(req)?
                .map(BftActionOutcome::MintResponse)),
            BftAction::Swap { req } => Ok(eng
                .cached_swap_response(req)?
                .map(BftActionOutcome::SwapResponse)),
            BftAction::Melt { req } => Ok(eng
                .cached_melt_response(req)?
                .map(BftActionOutcome::MeltResponse)),
            _ => Ok(None),
        })
        .await
    }

    /// Handle an authenticated, replay-protected `ForwardActionRequest` arriving on
    /// `POST /internal/v1/bft/forward` (C2 + C3 + C4 + H5 + M1).
    pub async fn handle_forwarded_action(
        &self,
        req: ForwardActionRequest,
    ) -> FedResult<BftActionOutcome> {
        // M1C: Cap view_change_msgs vector length before touching crypto or state.
        let max_guardians = self.engine.quorum().guardians.len();
        if req.view_change_msgs.len() > max_guardians {
            return Err(FedError::Quorum(format!(
                "ForwardActionRequest view_change_msgs length {} exceeds guardian count {max_guardians}",
                req.view_change_msgs.len()
            )));
        }

        // Pre-check replay window/nonce BEFORE running ML-DSA-65 verification.
        self.precheck_peer_replay_nonce_sync(req.from_guardian_id, req.timestamp_unix, req.nonce)?;

        let req_ver = req.clone();
        self.run_blocking(move |eng| {
            let fed_id = eng.federation_id();
            if req_ver.federation_id != fed_id {
                return Err(FedError::Quorum(
                    "ForwardActionRequest federation_id mismatch".into(),
                ));
            }
            req_ver.verify(eng.quorum())?;

            // C3: Strict forward whitelist — ONLY legitimate client-initiated actions plus
            // governance actions carrying an operator-quorum GovernanceCert verified up front!
            let gov_check = match &req_ver.action {
                BftAction::CreateMintQuote { .. }
                | BftAction::Mint { .. }
                | BftAction::Swap { .. }
                | BftAction::CreateMeltQuote { .. }
                | BftAction::Melt { .. } => None,
                BftAction::EnterMigrating {
                    target_fed_id,
                    deadline_unix,
                    gov_cert,
                } => Some((
                    gov_cert,
                    GovernanceActionKind::EnterMigrating,
                    GovernanceCert::payload_hash_enter_migrating(target_fed_id, *deadline_unix),
                )),
                BftAction::ResetCircuitBreaker { gov_cert } => Some((
                    gov_cert,
                    GovernanceActionKind::ResetCircuitBreaker,
                    GovernanceCert::payload_hash_reset_circuit_breaker(),
                )),
                BftAction::ResetFastConfs { gov_cert } => Some((
                    gov_cert,
                    GovernanceActionKind::ResetFastConfs,
                    GovernanceCert::payload_hash_reset_fast_confs(),
                )),
                BftAction::RotateTree {
                    force: true,
                    gov_cert: Some(gov_cert),
                } => Some((
                    gov_cert,
                    GovernanceActionKind::ForceRotateTree,
                    GovernanceCert::payload_hash_force_rotate_tree(),
                )),
                BftAction::PruneTree { tree_id, gov_cert } => Some((
                    gov_cert,
                    GovernanceActionKind::PruneTree,
                    GovernanceCert::payload_hash_prune_tree(*tree_id),
                )),
                _ => {
                    return Err(FedError::PolicyViolation(
                        "internal leader-only or unauthorized action rejected on /internal/v1/bft/forward"
                            .into(),
                    ));
                }
            };
            if let Some((gov_cert, kind, payload_hash)) = gov_check {
                let next_seq = eng.bft_replica_state()?.current_epoch_seq + 1;
                gov_cert.verify(eng.quorum(), &fed_id, kind, &payload_hash, next_seq)?;
                if eng.is_gov_cert_used(&gov_cert.digest())? {
                    return Err(FedError::InvalidRequest(
                        "governance certificate already used".into(),
                    ));
                }
            }
            Ok(())
        })
        .await?;

        self.record_peer_replay_nonce_sync(req.from_guardian_id, req.timestamp_unix, req.nonce)?;

        // H5: Do NOT unconditionally block on `sync_from_peers()` on every forwarded write!
        if req.min_view > 0 && !req.view_change_msgs.is_empty() {
            if let Ok(replica) = self.replica_state().await {
                let mut next_seq = replica.current_epoch_seq + 1;
                let max_vc_seq = req
                    .view_change_msgs
                    .iter()
                    .map(|m| m.epoch_seq)
                    .max()
                    .unwrap_or(0);
                if max_vc_seq > next_seq {
                    let _ = self.sync_from_peers().await;
                    if let Ok(rep2) = self.replica_state().await {
                        next_seq = rep2.current_epoch_seq + 1;
                    }
                }
                let (cur_view, _) = self.effective_view(next_seq, replica.current_view);
                if req.min_view > cur_view {
                    let _ = self
                        .apply_verified_view_change_quorum(
                            next_seq,
                            cur_view,
                            req.min_view,
                            req.view_change_msgs.clone(),
                        )
                        .await;
                }
            }
        }

        self.execute_action_inner(req.action, req.view_change_msgs)
            .await
    }

    /// Execute a deterministic [`BftAction`] across the `$M$-of-$N$` guardian cluster:
    /// - Returns cached idempotent responses immediately without burning a new BFT epoch (H4);
    /// - Forwards lock-free to the expected leader when `leader != local_id` (M3);
    /// - Runs quorum-verified view-change on unreachable leader (C2);
    /// - Acquires `commit_lock` ONLY when proposing locally as leader (M3), honoring any
    ///   `VerifiedHighQc` locked proposal first (C2) and retrying Phase-2 Commit without
    ///   double-proposing (H5).
    pub async fn execute_action(&self, action: BftAction) -> FedResult<BftActionOutcome> {
        self.execute_action_inner(action, Vec::new()).await
    }

    async fn execute_action_inner(
        &self,
        action: BftAction,
        mut pending_vc_msgs: Vec<ViewChangeMsg>,
    ) -> FedResult<BftActionOutcome> {
        // Fast-path idempotency check BEFORE acquiring locks or proposing (H4).
        if let Some(cached) = self.lookup_cached_action_outcome(&action).await? {
            return Ok(cached);
        }

        let local_id = self.local_guardian_id()?;
        let total_guardians = self.engine.quorum().sorted_guardian_ids().len().max(1) as u64;
        let max_attempts = total_guardians.saturating_add(3);
        let mut last_err: Option<FedError> = None;

        for _attempt in 0..max_attempts {
            let replica = self.replica_state().await?;
            let next_seq = replica.current_epoch_seq + 1;
            let (view, high_qc) = self.effective_view(next_seq, replica.current_view);
            let leader = self.engine.expected_leader(next_seq, view);

            if leader != local_id {
                // M3: Forward completely OUTSIDE `commit_lock` so A<->B transient view mismatch
                // can NEVER deadlock!
                match self
                    .forward_to_leader(leader, view, &pending_vc_msgs, &action)
                    .await
                {
                    ForwardResult::Outcome(outcome) => {
                        let _ = self.sync_from_peers().await;
                        return Ok(*outcome);
                    }
                    ForwardResult::RemoteRejected(err) => return Err(err),
                    ForwardResult::LeaderUnavailable(reason) => {
                        // H5: Record leader stall so censoring leaders answering 200 OK on
                        // `/clock-sample` cannot veto view-change!
                        self.record_leader_stall(next_seq, view);
                        last_err = Some(FedError::Quorum(format!(
                            "leader guardian {leader} unreachable at (seq={next_seq}, view={view}): {reason}"
                        )));
                        if self.sync_from_peers().await.unwrap_or(0) > 0 {
                            if let Some(cached) = self.lookup_cached_action_outcome(&action).await?
                            {
                                return Ok(cached);
                            }
                            continue;
                        }
                        if let Ok((_new_view, vc_msgs)) =
                            self.initiate_view_change(next_seq, view, view + 1).await
                        {
                            pending_vc_msgs = vc_msgs;
                        }
                        continue;
                    }
                }
            }

            // M3: Acquire `commit_lock` ONLY when WE are the leader proposing locally!
            let leader_result = {
                let _serial_guard = self.commit_lock.lock().await;

                if let Some(cached) = self.lookup_cached_action_outcome(&action).await? {
                    return Ok(cached);
                }

                let cur_replica = self.replica_state().await?;
                let cur_next_seq = cur_replica.current_epoch_seq + 1;
                let (cur_view, cur_high_qc) =
                    self.effective_view(cur_next_seq, cur_replica.current_view);
                if self.engine.expected_leader(cur_next_seq, cur_view) != local_id {
                    continue;
                }

                // C2: Re-propose any locked `VerifiedHighQc` proposal FIRST before a fresh action.
                let effective_high_qc = cur_high_qc.or(high_qc);
                if let Some(ref hqc) = effective_high_qc {
                    if let Some(ref locked_prop) = hqc.proposal {
                        match self
                            .propose_and_commit_as_leader(
                                cur_view,
                                locked_prop.action.clone(),
                                Some(hqc.prepare_qc.clone()),
                            )
                            .await
                        {
                            Ok(locked_outcome) => {
                                if locked_prop.action == action {
                                    return Ok(locked_outcome);
                                }
                                continue;
                            }
                            Err(e) => Err(e),
                        }
                    } else {
                        let prepared = self.refresh_leader_action(&action).await?;
                        self.propose_and_commit_as_leader(
                            cur_view,
                            prepared,
                            Some(hqc.prepare_qc.clone()),
                        )
                        .await
                    }
                } else {
                    let prepared = self.refresh_leader_action(&action).await?;
                    self.propose_and_commit_as_leader(cur_view, prepared, None)
                        .await
                }
            };

            match leader_result {
                Ok(outcome) => return Ok(outcome),
                Err(FedError::Quorum(msg)) => {
                    last_err = Some(FedError::Quorum(msg));
                    if self.sync_from_peers().await.unwrap_or(0) == 0 {
                        if let Ok((_nv, vc_msgs)) =
                            self.initiate_view_change(next_seq, view, view + 1).await
                        {
                            pending_vc_msgs = vc_msgs;
                        }
                    }
                    continue;
                }
                Err(e) => return Err(e),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            FedError::Quorum("distributed BFT failed to reach quorum after view changes".into())
        }))
    }

    /// Execute an internal leader-only [`BftAction`] directly when this guardian is the expected
    /// leader; returns `Ok(None)` cleanly if another guardian is the expected leader (C3).
    async fn execute_leader_only_action(
        &self,
        action: BftAction,
    ) -> FedResult<Option<BftActionOutcome>> {
        let local_id = self.local_guardian_id()?;
        let _serial_guard = self.commit_lock.lock().await;
        let replica = self.replica_state().await?;
        let next_seq = replica.current_epoch_seq + 1;
        let (cur_view, high_qc) = self.effective_view(next_seq, replica.current_view);
        if self.engine.expected_leader(next_seq, cur_view) != local_id {
            return Ok(None);
        }
        if let Some(ref hqc) = high_qc {
            if let Some(ref locked_prop) = hqc.proposal {
                let locked_outcome = self
                    .propose_and_commit_as_leader(
                        cur_view,
                        locked_prop.action.clone(),
                        Some(hqc.prepare_qc.clone()),
                    )
                    .await?;
                return Ok((locked_prop.action == action).then_some(locked_outcome));
            }
        }
        let outcome = self
            .propose_and_commit_as_leader(cur_view, action, high_qc.map(|h| h.prepare_qc))
            .await?;
        Ok(Some(outcome))
    }

    async fn refresh_leader_action(&self, action: &BftAction) -> FedResult<BftAction> {
        match action {
            BftAction::CreateMintQuote {
                amount_grains,
                claim_pubkey,
                ..
            } => {
                let amt = *amount_grains;
                let pk = claim_pubkey.ok_or_else(|| {
                    FedError::InvalidRequest(
                        "CreateMintQuote requires a valid SQIsign claim_pubkey".into(),
                    )
                })?;
                self.run_blocking(move |eng| {
                    eng.build_create_mint_quote_action(&MintQuoteRequest {
                        amount_grains: amt,
                        claim_pubkey: pk,
                    })
                })
                .await
            }
            BftAction::CreateMeltQuote { req, .. } => {
                let req_clone = req.clone();
                self.run_blocking(move |eng| eng.build_create_melt_quote_action(req_clone))
                    .await
            }
            _ => Ok(action.clone()),
        }
    }

    async fn forward_to_leader(
        &self,
        leader_id: u8,
        min_view: u64,
        view_change_msgs: &[ViewChangeMsg],
        action: &BftAction,
    ) -> ForwardResult {
        let Some(leader_url) = self.peer_urls.get(&leader_id).cloned() else {
            return ForwardResult::LeaderUnavailable(format!(
                "missing peer_url for leader guardian {leader_id}"
            ));
        };
        let local_id = match self.local_guardian_id() {
            Ok(id) => id,
            Err(e) => return ForwardResult::RemoteRejected(e),
        };
        let action_clone = action.clone();
        let vc_clone = view_change_msgs.to_vec();
        let forward_path = "/internal/v1/bft/forward";
        let (body, headers) = match self
            .run_blocking(move |eng| {
                let mut req = ForwardActionRequest {
                    federation_id: eng.federation_id(),
                    from_guardian_id: local_id,
                    min_view,
                    timestamp_unix: unix_now_secs(),
                    nonce: random_nonce16(),
                    view_change_msgs: vc_clone,
                    action: action_clone,
                    sig: Vec::new(),
                };
                let digest = req.digest();
                req.sig = eng.quorum().sign_local_digest(&digest)?.signature;
                let body = encode_json_bytes(&req);
                let headers = Self::build_auth_headers_sync(
                    eng,
                    local_id,
                    leader_id,
                    "POST",
                    forward_path,
                    &body,
                )?;
                Ok((body, headers))
            })
            .await
        {
            Ok(pair) => pair,
            Err(e) => return ForwardResult::RemoteRejected(e),
        };

        let endpoint = format!("{leader_url}{forward_path}");
        let resp = match self
            .http
            .post(endpoint)
            .timeout(self.forward_timeout)
            .headers(headers)
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => return ForwardResult::LeaderUnavailable(e.to_string()),
        };

        let status = resp.status();
        if status.is_success() {
            match read_bounded_json::<BftActionOutcome>(resp, DEFAULT_PEER_MAX_BODY_BYTES).await {
                Ok(outcome) => ForwardResult::Outcome(Box::new(outcome)),
                Err(e) => ForwardResult::LeaderUnavailable(format!("decode forward outcome: {e}")),
            }
        } else if status.as_u16() == 502 || status.as_u16() == 504 {
            ForwardResult::LeaderUnavailable(format!("HTTP {status}"))
        } else {
            let body_text = read_bounded_text(resp, 64 * 1024).await;
            if let Ok(err_body) = serde_json::from_str::<ErrorBody>(&body_text) {
                if err_body.code == codes::INTERNAL_ERROR
                    && err_body.detail.to_ascii_lowercase().contains("quorum")
                {
                    return ForwardResult::LeaderUnavailable(err_body.detail);
                }
                return ForwardResult::RemoteRejected(map_error_body_to_fed_error(err_body));
            }
            ForwardResult::LeaderUnavailable(format!("HTTP {status}: {body_text}"))
        }
    }

    /// Collect remote votes from `set` until `votes.len() >= threshold`, verifying each
    /// candidate off-runtime (`spawn_blocking`) and breaking early with `abort_all()` (M4).
    async fn collect_quorum_votes<T, M, F>(
        &self,
        set: &mut JoinSet<Option<T>>,
        votes: &mut Vec<T>,
        seen: &mut BTreeSet<u8>,
        matches_round: M,
        voter_id: fn(&T) -> u8,
        verify_fn: F,
    ) where
        T: Clone + Send + 'static,
        M: Fn(&T) -> bool,
        F: Fn(&GuardianQuorum, &T) -> bool + Copy + Send + 'static,
    {
        let threshold = self.engine.quorum().threshold as usize;
        while votes.len() < threshold {
            let Some(res) = set.join_next().await else {
                break;
            };
            if let Ok(Some(vote)) = res {
                let vid = voter_id(&vote);
                if matches_round(&vote) && !seen.contains(&vid) {
                    let v_clone = vote.clone();
                    let ok = self
                        .run_blocking_ok(move |eng| verify_fn(eng.quorum(), &v_clone))
                        .await
                        .unwrap_or(false);
                    if ok {
                        seen.insert(vid);
                        votes.push(vote);
                    }
                }
            }
        }
        set.abort_all();
    }

    async fn run_prepare_phase(
        &self,
        proposal: &BftProposal,
        prop_hash: Hash32,
        action_digest: Hash32,
        peers: &[(u8, String)],
    ) -> FedResult<(PrepareQc, BTreeSet<u8>)> {
        let fed_id = self.engine.federation_id();
        let threshold = self.engine.quorum().threshold as usize;
        let sub_timeout = self.sub_rpc_timeout;
        let epoch_seq = proposal.epoch_seq;
        let view = proposal.view;

        // M1B: finish local proposal validation BEFORE broadcasting to peers!
        let prop_local = proposal.clone();
        let local_prep = self
            .run_blocking(move |eng| eng.handle_prepare(&prop_local))
            .await?;

        let mut votes = Vec::with_capacity(threshold);
        let mut seen = BTreeSet::new();
        if local_prep.proposal_hash == prop_hash && local_prep.action_digest == action_digest {
            seen.insert(local_prep.voter_id);
            votes.push(local_prep);
        }

        let body = encode_json_bytes(proposal);
        let prepare_path = "/internal/v1/bft/prepare";
        let target_gids: Vec<u8> = peers.iter().map(|(gid, _)| *gid).collect();
        let header_batch = self
            .build_peer_auth_headers_batch(&target_gids, "POST", prepare_path, &body)
            .await?;
        let mut set = JoinSet::new();
        for ((_gid, url), headers) in peers.iter().zip(header_batch) {
            let client = self.http.clone();
            let body_c = body.clone();
            let endpoint = format!("{url}{prepare_path}");
            set.spawn(async move {
                post_peer_authed_json_bytes::<PrepareVote>(
                    &client,
                    &endpoint,
                    headers,
                    body_c,
                    sub_timeout,
                )
                .await
            });
        }

        self.collect_quorum_votes(
            &mut set,
            &mut votes,
            &mut seen,
            |v| {
                v.federation_id == fed_id
                    && v.epoch_seq == epoch_seq
                    && v.view == view
                    && v.proposal_hash == prop_hash
                    && v.action_digest == action_digest
            },
            |v| v.voter_id,
            |q, v| v.verify(q).is_ok(),
        )
        .await;

        if votes.len() < threshold {
            return Err(FedError::Quorum(format!(
                "Phase-1 Prepare failed for (epoch_seq={epoch_seq}, view={view}): got {} valid votes, need >= {threshold}",
                votes.len()
            )));
        }

        Ok((
            PrepareQc {
                federation_id: fed_id,
                epoch_seq,
                view,
                proposal_hash: prop_hash,
                action_digest,
                votes,
            },
            seen,
        ))
    }

    async fn run_pre_commit_phase(
        &self,
        proposal: &BftProposal,
        prepare_qc: &PrepareQc,
        seen_prep_voters: &BTreeSet<u8>,
        peers: &[(u8, String)],
    ) -> FedResult<(PreCommitQc, BTreeSet<u8>)> {
        let fed_id = self.engine.federation_id();
        let threshold = self.engine.quorum().threshold as usize;
        let sub_timeout = self.sub_rpc_timeout;
        let epoch_seq = proposal.epoch_seq;
        let view = proposal.view;
        let prop_hash = prepare_qc.proposal_hash;
        let action_digest = prepare_qc.action_digest;

        // C1: Durably lock `PrepareQc` locally BEFORE entering Phase-2 fan-out.
        let prop_pc = proposal.clone();
        let pqc_pc = prepare_qc.clone();
        let local_pc = self
            .run_blocking(move |eng| eng.handle_pre_commit(&prop_pc, &pqc_pc))
            .await?;

        let mut votes = Vec::with_capacity(threshold);
        let mut seen = BTreeSet::new();
        if local_pc.proposal_hash == prop_hash && local_pc.action_digest == action_digest {
            seen.insert(local_pc.voter_id);
            votes.push(local_pc);
        }

        let local_id = self.local_guardian_id()?;
        let pre_commit_path = "/internal/v1/bft/pre-commit";
        let compact_body = encode_json_bytes(&PreCommitRequest {
            proposal: None,
            prepare_qc: prepare_qc.clone(),
        });
        let full_body = encode_json_bytes(&PreCommitRequest {
            proposal: Some(proposal.clone()),
            prepare_qc: prepare_qc.clone(),
        });

        let compact_hash = peer_body_hash(&compact_body);
        let full_hash = peer_body_hash(&full_body);
        let peer_specs: Vec<(u8, bool)> = peers
            .iter()
            .map(|(gid, _)| (*gid, seen_prep_voters.contains(gid)))
            .collect();
        let header_batch = self
            .run_blocking(move |eng| {
                let fed_id = eng.federation_id();
                peer_specs
                    .into_iter()
                    .map(|(target_gid, is_compact)| {
                        let body_hash = if is_compact {
                            &compact_hash
                        } else {
                            &full_hash
                        };
                        build_signed_peer_auth_headers_from_hash(
                            &fed_id,
                            local_id,
                            target_gid,
                            "POST",
                            pre_commit_path,
                            body_hash,
                            |digest| eng.quorum().sign_local_digest(digest),
                        )
                    })
                    .collect::<FedResult<Vec<_>>>()
            })
            .await?;

        let mut set = JoinSet::new();
        for ((gid, url), primary_headers) in peers.iter().zip(header_batch) {
            let client = self.http.clone();
            let (primary, fallback) = if seen_prep_voters.contains(gid) {
                (
                    compact_body.clone(),
                    Some(FallbackAuthContext {
                        engine: Arc::clone(&self.engine),
                        local_id,
                        target_gid: *gid,
                        path: pre_commit_path,
                        body: full_body.clone(),
                    }),
                )
            } else {
                (full_body.clone(), None)
            };
            let endpoint = format!("{url}{pre_commit_path}");
            set.spawn(async move {
                post_peer_authed_json_with_404_fallback::<PreCommitVote, R, V>(
                    &client,
                    &endpoint,
                    primary_headers,
                    primary,
                    fallback,
                    sub_timeout,
                )
                .await
            });
        }

        self.collect_quorum_votes(
            &mut set,
            &mut votes,
            &mut seen,
            |v| {
                v.federation_id == fed_id
                    && v.epoch_seq == epoch_seq
                    && v.view == view
                    && v.proposal_hash == prop_hash
                    && v.action_digest == action_digest
            },
            |v| v.voter_id,
            |q, v| v.verify(q).is_ok(),
        )
        .await;

        if votes.len() < threshold {
            return Err(FedError::Quorum(format!(
                "Phase-2 PreCommit failed for (epoch_seq={epoch_seq}, view={view}): got {} valid votes, need >= {threshold}",
                votes.len()
            )));
        }

        Ok((
            PreCommitQc {
                federation_id: fed_id,
                epoch_seq,
                view,
                proposal_hash: prop_hash,
                action_digest,
                votes,
            },
            seen,
        ))
    }

    async fn run_commit_phase(
        &self,
        proposal: &BftProposal,
        prepare_qc: &PrepareQc,
        pre_commit_qc: &PreCommitQc,
        peers_with_proposal: &BTreeSet<u8>,
        peers: &[(u8, String)],
    ) -> FedResult<(CommitQc, BftActionOutcome, Vec<GuardianSignature>)> {
        let fed_id = self.engine.federation_id();
        let threshold = self.engine.quorum().threshold as usize;
        let sub_timeout = self.sub_rpc_timeout;
        let epoch_seq = proposal.epoch_seq;
        let view = proposal.view;
        let prop_hash = prepare_qc.proposal_hash;

        let eng_commit = Arc::clone(&self.engine);
        let prop_c = proposal.clone();
        let pqc_c = prepare_qc.clone();
        let pcqc_c = pre_commit_qc.clone();
        let local_commit_handle =
            tokio::task::spawn_blocking(move || eng_commit.handle_commit(&prop_c, &pqc_c, &pcqc_c));

        let local_id = self.local_guardian_id()?;
        let commit_path = "/internal/v1/bft/commit";
        let compact_body = encode_json_bytes(&CommitRequest {
            proposal: None,
            prepare_qc: prepare_qc.clone(),
            pre_commit_qc: pre_commit_qc.clone(),
        });
        let full_body = encode_json_bytes(&CommitRequest {
            proposal: Some(proposal.clone()),
            prepare_qc: prepare_qc.clone(),
            pre_commit_qc: pre_commit_qc.clone(),
        });

        let compact_hash = peer_body_hash(&compact_body);
        let full_hash = peer_body_hash(&full_body);
        let peer_specs: Vec<(u8, bool)> = peers
            .iter()
            .map(|(gid, _)| (*gid, peers_with_proposal.contains(gid)))
            .collect();
        let header_batch = self
            .run_blocking(move |eng| {
                let fed_id = eng.federation_id();
                peer_specs
                    .into_iter()
                    .map(|(target_gid, is_compact)| {
                        let body_hash = if is_compact {
                            &compact_hash
                        } else {
                            &full_hash
                        };
                        build_signed_peer_auth_headers_from_hash(
                            &fed_id,
                            local_id,
                            target_gid,
                            "POST",
                            commit_path,
                            body_hash,
                            |digest| eng.quorum().sign_local_digest(digest),
                        )
                    })
                    .collect::<FedResult<Vec<_>>>()
            })
            .await?;

        // Fan out first Phase-3 round concurrently with local commit, omitting the 60 KB STARK
        // proposal body for peers that already voted in Phase 1 or Phase 2 (with automatic 404
        // fallback to the full proposal if a peer restarted or evicted its cache).
        let mut commit_set = JoinSet::new();
        for ((gid, url), primary_headers) in peers.iter().zip(header_batch) {
            let client = self.http.clone();
            let (primary, fallback) = if peers_with_proposal.contains(gid) {
                (
                    compact_body.clone(),
                    Some(FallbackAuthContext {
                        engine: Arc::clone(&self.engine),
                        local_id,
                        target_gid: *gid,
                        path: commit_path,
                        body: full_body.clone(),
                    }),
                )
            } else {
                (full_body.clone(), None)
            };
            let endpoint = format!("{url}{commit_path}");
            commit_set.spawn(async move {
                post_peer_authed_json_with_404_fallback::<CommitVote, R, V>(
                    &client,
                    &endpoint,
                    primary_headers,
                    primary,
                    fallback,
                    sub_timeout,
                )
                .await
            });
        }

        let (local_cv, outcome) = local_commit_handle
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let result_epoch_id = local_cv.result_epoch_id;
        let result_tree_id = local_cv.result_tree_id;
        let result_leaf_count = local_cv.result_leaf_count;
        let result_anchor_root = local_cv.result_anchor_root;
        let result_epoch_ts = local_cv.epoch_timestamp;

        let mut commit_votes = Vec::with_capacity(threshold);
        let mut seen_commit_voters = BTreeSet::new();
        seen_commit_voters.insert(local_cv.voter_id);
        commit_votes.push(local_cv);

        for retry in 0..=MAX_PHASE2_COMMIT_RETRIES {
            self.collect_quorum_votes(
                &mut commit_set,
                &mut commit_votes,
                &mut seen_commit_voters,
                |cv| {
                    cv.federation_id == fed_id
                        && cv.epoch_seq == epoch_seq
                        && cv.view == view
                        && cv.proposal_hash == prop_hash
                        && cv.result_epoch_id == result_epoch_id
                        && cv.result_tree_id == result_tree_id
                        && cv.result_leaf_count == result_leaf_count
                        && cv.result_anchor_root == result_anchor_root
                        && cv.epoch_timestamp == result_epoch_ts
                },
                |cv| cv.voter_id,
                |q, cv| cv.verify(q).is_ok(),
            )
            .await;

            if commit_votes.len() >= threshold || retry == MAX_PHASE2_COMMIT_RETRIES {
                break;
            }
            // H5: Local replica already committed `epoch_seq` under a valid `PreCommitQc` — retry
            // remaining peers rather than view-changing and double-proposing!
            tokio::time::sleep(Duration::from_millis(50 * (retry as u64 + 1))).await;
            let retry_peers: Vec<(u8, String)> = peers
                .iter()
                .filter(|(gid, _)| !seen_commit_voters.contains(gid))
                .cloned()
                .collect();
            let retry_gids: Vec<u8> = retry_peers.iter().map(|(gid, _)| *gid).collect();
            let Ok(retry_headers) = self
                .build_peer_auth_headers_batch(&retry_gids, "POST", commit_path, &full_body)
                .await
            else {
                continue;
            };
            for ((_gid, url), headers) in retry_peers.into_iter().zip(retry_headers) {
                let client = self.http.clone();
                let body_c = full_body.clone();
                let endpoint = format!("{url}{commit_path}");
                commit_set.spawn(async move {
                    post_peer_authed_json_bytes::<CommitVote>(
                        &client,
                        &endpoint,
                        headers,
                        body_c,
                        sub_timeout,
                    )
                    .await
                });
            }
        }

        if commit_votes.len() < threshold {
            // Return `FedError::Rpc` (NOT `FedError::Quorum`) so `execute_action` NEVER initiates
            // a view-change or double-proposes over an already locally-committed epoch (H5)!
            return Err(FedError::Rpc(format!(
                "Phase-3 Commit for epoch_seq={epoch_seq} collected {} of {threshold} votes after retries",
                commit_votes.len()
            )));
        }

        // M1: Extract already-verified attestation sigs directly without re-verifying 3x!
        let att_sigs: Vec<GuardianSignature> = commit_votes
            .iter()
            .map(|cv| GuardianSignature {
                guardian_id: cv.voter_id,
                signature: cv.attestation_sig.clone(),
            })
            .collect();

        let commit_qc = CommitQc {
            federation_id: fed_id,
            epoch_seq,
            view,
            proposal_hash: prop_hash,
            result_epoch_id,
            result_tree_id,
            result_leaf_count,
            result_anchor_root,
            epoch_timestamp: result_epoch_ts,
            votes: commit_votes,
        };
        Ok((commit_qc, outcome, att_sigs))
    }

    async fn fanout_finalize_commit_qc(
        &self,
        epoch_seq: u64,
        commit_qc: CommitQc,
        peers: &[(u8, String)],
    ) {
        if peers.is_empty() {
            return;
        }
        let commit_qc_path = "/internal/v1/bft/commit-qc";
        let body = encode_json_bytes(&FinalizeCommitQcRequest {
            federation_id: self.engine.federation_id(),
            epoch_seq,
            commit_qc,
        });
        let target_gids: Vec<u8> = peers.iter().map(|(gid, _)| *gid).collect();
        let Ok(header_batch) = self
            .build_peer_auth_headers_batch(&target_gids, "POST", commit_qc_path, &body)
            .await
        else {
            return;
        };
        let sub_timeout = self.sub_rpc_timeout;
        let (ack_tx, mut ack_rx) = tokio::sync::mpsc::channel::<()>(peers.len());
        for ((_gid, url), headers) in peers.iter().zip(header_batch) {
            let client = self.http.clone();
            let body_c = body.clone();
            let endpoint = format!("{url}{commit_qc_path}");
            let tx = ack_tx.clone();
            tokio::spawn(async move {
                if let Ok(resp) = client
                    .post(endpoint)
                    .timeout(sub_timeout)
                    .headers(headers)
                    .header(CONTENT_TYPE, "application/json")
                    .body(body_c)
                    .send()
                    .await
                {
                    if resp.status().is_success() {
                        let _ = tx.send(()).await;
                    }
                }
            });
        }
        drop(ack_tx);
        let target_acks = peers.len();
        let _ = tokio::time::timeout(FINALIZE_FANOUT_GRACE, async {
            let mut acked = 0usize;
            while acked < target_acks && ack_rx.recv().await.is_some() {
                acked += 1;
            }
        })
        .await;
    }

    /// Drive a full 3-Phase Byzantine-Safe BFT round as the expected leader for `(next_seq, view)` (C1).
    async fn propose_and_commit_as_leader(
        &self,
        view: u64,
        action: BftAction,
        high_qc: Option<PrepareQc>,
    ) -> FedResult<BftActionOutcome> {
        let local_id = self.local_guardian_id()?;
        let peers = self.remote_peers(local_id);

        // 1. Build leader proposal with exact timestamp matching `validate_proposal_timestamp`.
        let proposal = self
            .run_blocking(move |eng| {
                let proposal_ts = match &action {
                    BftAction::AdvanceClock {
                        epoch_timestamp, ..
                    } => *epoch_timestamp,
                    _ => eng.info()?.epoch_timestamp,
                };
                eng.build_proposal_with_high_qc(view, proposal_ts, action, high_qc)
            })
            .await?;

        let epoch_seq = proposal.epoch_seq;
        let (action_digest, prop_hash) = proposal.digests();

        // 2. Phase 1: Prepare
        let (prepare_qc, seen_prep_voters) = self
            .run_prepare_phase(&proposal, prop_hash, action_digest, &peers)
            .await?;

        // 3. Phase 2 (C1): Mandatory PreCommit durable lock round
        let (pre_commit_qc, seen_pc_voters) = self
            .run_pre_commit_phase(&proposal, &prepare_qc, &seen_prep_voters, &peers)
            .await?;

        let peers_with_proposal: BTreeSet<u8> =
            seen_prep_voters.union(&seen_pc_voters).copied().collect();

        // 4. Phase 3: Commit carrying verified `PreCommitQc`
        let (commit_qc, mut outcome, att_sigs) = self
            .run_commit_phase(
                &proposal,
                &prepare_qc,
                &pre_commit_qc,
                &peers_with_proposal,
                &peers,
            )
            .await?;
        let result_epoch_id = commit_qc.result_epoch_id;

        // 5. Phase 4: Finalize CommitQc locally first, then fan out to peers.
        let cqc_local = commit_qc.clone();
        self.run_blocking(move |eng| eng.handle_finalize_commit_qc(epoch_seq, &cqc_local))
            .await?;

        // C7: For `CreateMintQuote`, reload finalized `MintQuote` with `>= M` verified `guardian_sigs`.
        if let BftActionOutcome::MintQuote(ref mut pub_q) = outcome {
            let qid = pub_q.quote_id.clone();
            if let Ok(refreshed) = self.run_blocking(move |eng| eng.get_mint_quote(&qid)).await {
                *pub_q = refreshed;
            }
        }

        self.fanout_finalize_commit_qc(epoch_seq, commit_qc, &peers)
            .await;

        {
            let mut vs = self.view_state.lock().unwrap();
            vs.epoch_seq = epoch_seq + 1;
            vs.view = 0;
            vs.high_qc = None;
        }
        self.note_epoch_progress(epoch_seq);

        // H4: Preserve cached response's original epoch_id/guardian_sigs if outcome is a stale
        // idempotent replay; only stamp fresh sigs when outcome matches this epoch.
        let should_stamp = match &outcome {
            BftActionOutcome::MintResponse(r) => r.epoch_id == result_epoch_id,
            BftActionOutcome::SwapResponse(r) => r.epoch_id == result_epoch_id,
            BftActionOutcome::MeltResponse(r) => r.epoch_id == result_epoch_id,
            _ => true,
        };
        if should_stamp {
            outcome.set_guardian_sigs(att_sigs);
        }
        Ok(outcome)
    }

    /// Catch up this guardian's `redb` state by fetching committed [`BftLogEntry`] batches from
    /// online peers (`GET /internal/v1/bft/log`, authenticated with `x-bft-*` headers, C4).
    ///
    /// **H2 (Byzantine fallback):** Retains ALL peer responses sorted by descending length and
    /// falls back to the next peer if any entry fails verification — a single Byzantine peer
    /// returning 100 forged entries can NEVER break catch-up!
    pub async fn sync_from_peers(&self) -> FedResult<usize> {
        let local_id = self.local_guardian_id()?;
        let peers = self.remote_peers(local_id);
        if peers.is_empty() {
            return Ok(0);
        }
        let threshold = self.engine.quorum().threshold as usize;
        let sub_timeout = self.sub_rpc_timeout;
        let mut total_replayed = 0usize;

        loop {
            let local_seq = self.replica_state().await?.current_epoch_seq;
            let from_seq = local_seq + 1;
            let path_and_query =
                format!("/internal/v1/bft/log?from_seq={from_seq}&limit={DEFAULT_LOG_SYNC_BATCH}");

            let target_gids: Vec<u8> = peers.iter().map(|(gid, _)| *gid).collect();
            let Ok(header_batch) = self
                .build_peer_auth_headers_batch(&target_gids, "GET", &path_and_query, &[])
                .await
            else {
                break;
            };
            let mut fetch_set = JoinSet::new();
            for ((_gid, url), headers) in peers.iter().zip(header_batch) {
                let client = self.http.clone();
                let endpoint = format!("{url}{path_and_query}");
                fetch_set.spawn(async move {
                    let resp = client
                        .get(endpoint)
                        .timeout(sub_timeout)
                        .headers(headers)
                        .send()
                        .await
                        .ok()?;
                    if !resp.status().is_success() {
                        return None;
                    }
                    let earliest_seq = resp
                        .headers()
                        .get(HEADER_BFT_LOG_EARLIEST_SEQ)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok());
                    let entries =
                        read_bounded_json::<Vec<BftLogEntry>>(resp, DEFAULT_PEER_MAX_BODY_BYTES)
                            .await
                            .ok()?;
                    if entries.len() > DEFAULT_LOG_SYNC_BATCH {
                        return None;
                    }
                    Some((entries, earliest_seq))
                });
            }

            // H2 + H5: Collect peer batches under short `sub_rpc_timeout` (`<= 2s`), breaking early
            // only once we have `>= threshold` batches with finalized-looking `CommitQc`s (or all
            // peers have replied) so 1 Byzantine peer + 1 tarpit peer cannot hide honest logs!
            let mut candidate_batches: Vec<Vec<BftLogEntry>> = Vec::new();
            let mut finalized_batches = 0usize;
            let mut replied_peers = 0usize;
            let mut min_peer_earliest_seq: Option<u64> = None;
            let _ = tokio::time::timeout(sub_timeout, async {
                while let Some(res) = fetch_set.join_next().await {
                    if let Ok(Some((entries, earliest_seq))) = res {
                        replied_peers += 1;
                        if let Some(earliest) = earliest_seq {
                            min_peer_earliest_seq = Some(
                                min_peer_earliest_seq.map_or(earliest, |cur| cur.min(earliest)),
                            );
                        }
                        if !entries.is_empty() {
                            if entries
                                .first()
                                .is_some_and(|e| e.commit_qc.votes.len() >= threshold)
                            {
                                finalized_batches += 1;
                            }
                            candidate_batches.push(entries);
                        }
                        if replied_peers >= peers.len() || finalized_batches >= threshold {
                            break;
                        }
                    }
                }
            })
            .await;
            fetch_set.abort_all();

            if candidate_batches.is_empty() {
                if let Some(earliest) = min_peer_earliest_seq {
                    if earliest > from_seq {
                        eprintln!(
                            "[scruple-mint] BFT catch-up stalled (local_seq={local_seq}, requested_from_seq={from_seq}, \
                             min_peer_earliest_seq={earliest}, replied_peers={replied_peers}): requested epoch_seq \
                             has been pruned on all responding peers; restore this guardian from a recent \
                             federation.redb backup within the retention window or sync from an archive peer \
                             running --bft-log-retention-secs 0"
                        );
                    }
                }
                break;
            }
            candidate_batches.sort_by_key(|b| std::cmp::Reverse(b.len()));

            let mut replayed_this_pass = 0usize;
            for mut batch in candidate_batches {
                batch.sort_by_key(|e| e.epoch_seq);
                let mut current_tip = local_seq + replayed_this_pass as u64;
                for entry in batch {
                    if entry.epoch_seq <= current_tip {
                        continue;
                    }
                    if entry.epoch_seq != current_tip + 1 {
                        break;
                    }
                    match self
                        .run_blocking(move |eng| eng.replay_committed_entry(&entry))
                        .await
                    {
                        Ok(()) => {
                            replayed_this_pass += 1;
                            total_replayed += 1;
                            current_tip += 1;
                        }
                        Err(_) => break,
                    }
                }
            }

            if replayed_this_pass == 0 {
                break;
            }
            self.note_epoch_progress(local_seq + replayed_this_pass as u64);
        }

        Ok(total_replayed)
    }

    fn max_obs_per_peer(&self) -> usize {
        self.engine
            .config()
            .max_active_unpaid_mint_quotes
            .max(64)
            .saturating_mul(2)
            .max(256)
    }

    /// Authenticated GET observation fan-out shared by fast-reorg and deposit consensus (#6).
    async fn fetch_peer_observations<T: DeserializeOwned + Send + 'static>(
        &self,
        local_id: u8,
        path_and_query: &str,
        timeout: Duration,
        max_obs_per_peer: usize,
        log_label: Option<&'static str>,
    ) -> Vec<(u8, Vec<T>)> {
        let peers = self.remote_peers(local_id);
        let target_gids: Vec<u8> = peers.iter().map(|(gid, _)| *gid).collect();
        let Ok(header_batch) = self
            .build_peer_auth_headers_batch(&target_gids, "GET", path_and_query, &[])
            .await
        else {
            return Vec::new();
        };
        let mut set = JoinSet::new();
        for ((peer_gid, url), headers) in peers.iter().zip(header_batch) {
            let client = self.http.clone();
            let endpoint = format!("{url}{path_and_query}");
            let expected_gid = *peer_gid;
            set.spawn(async move {
                let resp = match client
                    .get(&endpoint)
                    .timeout(timeout)
                    .headers(headers)
                    .send()
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        if let Some(lbl) = log_label {
                            eprintln!(
                                "[scruple-mint] {lbl} peer g{expected_gid} ({endpoint}) request failed: {e}"
                            );
                        }
                        return None;
                    }
                };
                if !resp.status().is_success() {
                    if let Some(lbl) = log_label {
                        eprintln!(
                            "[scruple-mint] {lbl} peer g{expected_gid} returned HTTP {}",
                            resp.status()
                        );
                    }
                    return None;
                }
                let obs_list = match read_bounded_json::<Vec<T>>(resp, DEFAULT_PEER_MAX_BODY_BYTES)
                    .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        if let Some(lbl) = log_label {
                            eprintln!(
                                "[scruple-mint] {lbl} peer g{expected_gid} decode error: {e}"
                            );
                        }
                        return None;
                    }
                };
                if obs_list.len() > max_obs_per_peer {
                    if let Some(lbl) = log_label {
                        eprintln!(
                            "[scruple-mint] {lbl} peer g{expected_gid} returned {} observations > cap {max_obs_per_peer}",
                            obs_list.len()
                        );
                    }
                    return None;
                }
                Some((expected_gid, obs_list))
            });
        }

        let mut results = Vec::with_capacity(peers.len());
        if tokio::time::timeout(timeout, async {
            while let Some(res) = set.join_next().await {
                if let Ok(Some(item)) = res {
                    results.push(item);
                }
            }
        })
        .await
        .is_err()
        {
            if let Some(lbl) = log_label {
                eprintln!(
                    "[scruple-mint] {lbl} peer fan-out timed out after {:?} ({}/{} peers responded)",
                    timeout,
                    results.len(),
                    peers.len()
                );
            }
        }
        set.abort_all();
        results
    }

    /// Decentralized fast-confirmation reorg consensus (H3, #1, #6).
    pub async fn tick_distributed_fast_reorgs(&self) -> FedResult<usize> {
        if !self.is_current_leader().await {
            return Ok(0);
        }
        let local_id = self.local_guardian_id()?;
        let fed_id = self.engine.federation_id();
        let threshold = self.engine.quorum().threshold as usize;

        if !self
            .run_blocking(|eng| eng.has_unabsorbed_fast_issued_quotes())
            .await?
        {
            return Ok(0);
        }

        let local_obs = self
            .run_blocking(|eng| eng.collect_local_fast_reorg_observations())
            .await?;
        let peer_results: Vec<(u8, Vec<FastConfReorgObservation>)> = self
            .fetch_peer_observations(
                local_id,
                "/internal/v1/bft/fast-reorg-observations",
                self.sub_rpc_timeout,
                self.max_obs_per_peer(),
                None,
            )
            .await;

        let mut deduped_obs: Vec<FastConfReorgObservation> = Vec::new();
        let mut seen_keys: BTreeSet<(u8, String, Hash32)> = BTreeSet::new();
        for (expected_gid, obs_list) in std::iter::once((local_id, local_obs)).chain(peer_results) {
            for obs in obs_list {
                if obs.guardian_id == expected_gid
                    && seen_keys.insert((
                        obs.guardian_id,
                        obs.quote_id.clone(),
                        obs.missing_l1_txid,
                    ))
                {
                    deduped_obs.push(obs);
                }
            }
        }
        if deduped_obs.is_empty() {
            return Ok(0);
        }

        let grouped = self
            .run_blocking_ok(move |eng| {
                let mut grouped: BTreeMap<String, BTreeMap<u8, FastConfReorgObservation>> =
                    BTreeMap::new();
                for obs in deduped_obs {
                    if obs.federation_id != fed_id {
                        continue;
                    }
                    let bucket = grouped.entry(obs.quote_id.clone()).or_default();
                    if !bucket.contains_key(&obs.guardian_id) && obs.verify(eng.quorum()).is_ok() {
                        bucket.insert(obs.guardian_id, obs);
                    }
                }
                grouped
            })
            .await?;

        let mut recorded = 0usize;
        for (quote_id, by_guardian) in grouped {
            if by_guardian.len() < threshold {
                continue;
            }
            let action = BftAction::RecordFastConfReorg {
                quote_id,
                observations: by_guardian.into_values().collect(),
            };
            match self.execute_leader_only_action(action).await {
                Ok(Some(_)) => recorded += 1,
                Ok(None) | Err(FedError::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(recorded)
    }

    /// Decentralized L1 deposit consensus (C4 authenticated + H3 Byzantine low-conf filter +
    /// fast_mint_max_grains / expiry / paused enforcement + H5 short sub-RPC timeout).
    pub async fn tick_distributed_deposits(&self) -> FedResult<DistributedDepositReport> {
        let _ = self.sync_from_peers().await;
        if !self.is_current_leader().await {
            return Ok(DistributedDepositReport::default());
        }
        // #1 (H3): Run distributed fast-confirmation reorg consensus BEFORE confirming any new
        // fast-confirmed deposits so a detected reorg immediately sets `fast_confirmations_paused`.
        let _ = self.tick_distributed_fast_reorgs().await;
        if !self.is_current_leader().await {
            return Ok(DistributedDepositReport::default());
        }

        let local_id = self.local_guardian_id()?;
        let fed_id = self.engine.federation_id();
        let threshold = self.engine.quorum().threshold as usize;
        let std_confs = self.engine.config().l1_policy.standard_confirmations;
        let fast_mint_max_grains = self.engine.config().l1_policy.fast_mint_max_grains;
        let obs_timeout = self.sub_rpc_timeout.max(DEFAULT_DEPOSIT_OBS_TIMEOUT);

        let ((cold_bal, hot_bal), local_obs, now_ts, fast_confs_paused) = self
            .run_blocking(|eng| {
                let bals = eng.sync_vault_utxos_from_l1()?;
                let obs = eng.collect_local_deposit_observations_bounded(
                    DEFAULT_MAX_DEPOSIT_OBS_PER_POLL,
                    true,
                )?;
                let now_ts = eng.info()?.epoch_timestamp;
                let fast_paused = eng.is_fast_confirmations_paused()?;
                Ok((bals, obs, now_ts, fast_paused))
            })
            .await?;

        let peer_results: Vec<(u8, Vec<DepositObservation>)> = self
            .fetch_peer_observations(
                local_id,
                "/internal/v1/bft/deposit-obs",
                obs_timeout,
                self.max_obs_per_peer(),
                Some("deposit-obs"),
            )
            .await;

        // #6: Deduplicate `(guardian_id, quote_id, l1_txid)` BEFORE running ML-DSA verification
        // and require each peer's observations to match `expected_gid`.
        let mut raw_obs: Vec<DepositObservation> = Vec::new();
        let mut seen_obs_keys: BTreeSet<(u8, String, Hash32)> = BTreeSet::new();
        for (expected_gid, obs_list) in std::iter::once((local_id, local_obs)).chain(peer_results) {
            for obs in obs_list {
                if obs.guardian_id == expected_gid
                    && seen_obs_keys.insert((obs.guardian_id, obs.quote_id.clone(), obs.l1_txid))
                {
                    raw_obs.push(obs);
                }
            }
        }

        // H3 + M1 + #4: Filter by quote's required confirmations & verify ML-DSA-65 off-runtime.
        type DepositGroupKey = (String, Hash32, u64, Vec<(Hash32, u32)>);
        let grouped = self
            .run_blocking_ok(move |eng| {
                let mut quote_cache: BTreeMap<String, Option<MintQuote>> = BTreeMap::new();
                let mut grouped: BTreeMap<DepositGroupKey, BTreeMap<u8, DepositObservation>> =
                    BTreeMap::new();
                for obs in raw_obs {
                    if obs.federation_id != fed_id || obs.credited_outpoints.is_empty() {
                        continue;
                    }
                    let quote_opt = quote_cache.entry(obs.quote_id.clone()).or_insert_with(|| {
                        match eng.get_mint_quote(&obs.quote_id) {
                            Ok(q) if q.state != MintQuoteState::DoubleSpendDetected => Some(q),
                            _ => None,
                        }
                    });
                    let Some(q) = quote_opt.as_ref() else {
                        continue;
                    };
                    let needed = if matches!(
                        q.state,
                        MintQuoteState::Expired | MintQuoteState::Paid | MintQuoteState::Issued
                    ) || now_ts > q.expiry_unix
                        || fast_confs_paused
                        || obs.confirmed_grains > fast_mint_max_grains
                    {
                        std_confs
                    } else {
                        q.required_confirmations
                    };
                    if obs.confirmations < needed {
                        continue;
                    }
                    let key = (
                        obs.quote_id.clone(),
                        obs.l1_txid,
                        obs.confirmed_grains,
                        obs.credited_outpoints.clone(),
                    );
                    let bucket = grouped.entry(key).or_default();
                    if !bucket.contains_key(&obs.guardian_id) && obs.verify(eng.quorum()).is_ok() {
                        bucket.insert(obs.guardian_id, obs);
                    }
                }
                grouped
            })
            .await?;

        let mut confirmed_count = 0usize;
        for ((quote_id, l1_txid, confirmed_grains, credited_outpoints), by_guardian) in grouped {
            if !self.is_current_leader().await {
                break;
            }
            if by_guardian.len() < threshold {
                continue;
            }
            let observations: Vec<DepositObservation> = by_guardian.into_values().collect();
            let confirmations = observations
                .iter()
                .map(|o| o.confirmations)
                .min()
                .unwrap_or(0);
            let action = BftAction::ConfirmDeposit {
                quote_id,
                l1_txid,
                confirmed_grains,
                confirmations,
                credited_outpoints,
                observations,
            };
            match self.execute_leader_only_action(action).await {
                Ok(Some(_)) => confirmed_count += 1,
                Ok(None) | Err(FedError::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
        }

        Ok(DistributedDepositReport {
            quotes_confirmed: confirmed_count,
            cold_balance_grains: cold_bal,
            hot_balance_grains: hot_bal,
        })
    }

    /// Collect `>= M` ML-DSA-authenticated AND inner-SQIsign-verified partial signatures from
    /// self and peers for either a regular melt batch (`is_anti_zombie = false`) or an anti-zombie
    /// invalidation sweep (`is_anti_zombie = true`), breaking early ONLY once `>= M` fully valid
    /// partial signatures arrive (H4 + M4 + M1).
    async fn collect_partial_sigs(
        &self,
        batch_id: &str,
        expected_txid: Hash32,
        is_anti_zombie: bool,
    ) -> FedResult<Vec<MeltPartialSig>> {
        let local_id = self.local_guardian_id()?;
        let fed_id = self.engine.federation_id();
        let threshold = self.engine.quorum().threshold as usize;
        let sig_timeout = self.sub_rpc_timeout.max(Duration::from_secs(4));

        let mut partials: Vec<MeltPartialSig> = Vec::with_capacity(threshold);
        let mut seen: BTreeSet<u8> = BTreeSet::new();

        let bid_local = batch_id.to_string();
        if let Ok(local_ps) = self
            .run_blocking(move |eng| {
                if is_anti_zombie {
                    eng.sign_local_anti_zombie_sweep(&bid_local)
                } else {
                    eng.sign_local_melt_batch(&bid_local)
                }
            })
            .await
        {
            seen.insert(local_ps.guardian_id);
            partials.push(local_ps);
        }

        let peers = self.remote_peers(local_id);
        let target_gids: Vec<u8> = peers.iter().map(|(gid, _)| *gid).collect();
        let bid_batch = batch_id.to_string();
        let melt_sig_path = "/internal/v1/bft/melt-sig";
        let signed_reqs = self
            .run_blocking(move |eng| {
                let mut out = Vec::with_capacity(target_gids.len());
                for target_gid in target_gids {
                    let mut req = MeltSigRequest {
                        federation_id: fed_id,
                        from_guardian_id: local_id,
                        timestamp_unix: unix_now_secs(),
                        nonce: random_nonce16(),
                        batch_id: bid_batch.clone(),
                        is_anti_zombie,
                        sig: Vec::new(),
                    };
                    req.sig = eng.quorum().sign_local_digest(&req.digest())?.signature;
                    let body = encode_json_bytes(&req);
                    let headers = Self::build_auth_headers_sync(
                        eng,
                        local_id,
                        target_gid,
                        "POST",
                        melt_sig_path,
                        &body,
                    )?;
                    out.push((headers, body));
                }
                Ok(out)
            })
            .await
            .unwrap_or_default();

        let mut set = JoinSet::new();
        for ((_gid, url), (headers, body)) in peers.iter().zip(signed_reqs) {
            let client = self.http.clone();
            let endpoint = format!("{url}{melt_sig_path}");
            set.spawn(async move {
                post_peer_authed_json_bytes::<MeltPartialSig>(
                    &client,
                    &endpoint,
                    headers,
                    body,
                    sig_timeout,
                )
                .await
            });
        }

        while partials.len() < threshold {
            let Some(res) = set.join_next().await else {
                break;
            };
            if let Ok(Some(ps)) = res {
                if ps.federation_id == fed_id
                    && ps.batch_id == batch_id
                    && ps.l1_txid == expected_txid
                    && !seen.contains(&ps.guardian_id)
                {
                    let bid_v = batch_id.to_string();
                    let ps_c = ps.clone();
                    // H4: Verify BOTH outer ML-DSA-65 AND inner SQIsign signature(s) BEFORE inserting / `abort_all()`!
                    let ok = self
                        .run_blocking_ok(move |eng| {
                            eng.verify_partial_sig(&bid_v, &ps_c, is_anti_zombie)
                                .is_ok()
                        })
                        .await
                        .unwrap_or(false);
                    if ok {
                        seen.insert(ps.guardian_id);
                        partials.push(ps);
                    }
                }
            }
        }
        set.abort_all();
        Ok(partials)
    }

    /// Fetch raw `TxConfirmObservation`s across self + peers (`POST /internal/v1/bft/tx-obs`) under
    /// short `sub_rpc_timeout` (H5).
    async fn fetch_raw_tx_observations(
        &self,
        txids: &[Hash32],
    ) -> FedResult<Vec<TxConfirmObservation>> {
        let local_id = self.local_guardian_id()?;
        let fed_id = self.engine.federation_id();
        let sub_timeout = self.sub_rpc_timeout;

        let txids_local = txids.to_vec();
        let local_obs = self
            .run_blocking(move |eng| eng.collect_local_tx_observations(&txids_local))
            .await?;

        let peers = self.remote_peers(local_id);
        let target_gids: Vec<u8> = peers.iter().map(|(gid, _)| *gid).collect();
        let txids_batch = txids.to_vec();
        let tx_obs_path = "/internal/v1/bft/tx-obs";
        let signed_reqs = self
            .run_blocking(move |eng| {
                let mut out = Vec::with_capacity(target_gids.len());
                for target_gid in target_gids {
                    let mut req = TxObsRequest {
                        federation_id: fed_id,
                        from_guardian_id: local_id,
                        timestamp_unix: unix_now_secs(),
                        nonce: random_nonce16(),
                        txids: txids_batch.clone(),
                        sig: Vec::new(),
                    };
                    req.sig = eng.quorum().sign_local_digest(&req.digest())?.signature;
                    let body = encode_json_bytes(&req);
                    let headers = Self::build_auth_headers_sync(
                        eng,
                        local_id,
                        target_gid,
                        "POST",
                        tx_obs_path,
                        &body,
                    )?;
                    out.push((headers, body));
                }
                Ok(out)
            })
            .await
            .unwrap_or_default();

        let max_tx_obs = txids.len().max(1);
        let mut set = JoinSet::new();
        for ((_gid, url), (headers, body)) in peers.iter().zip(signed_reqs) {
            let client = self.http.clone();
            let endpoint = format!("{url}{tx_obs_path}");
            set.spawn(async move {
                let list = post_peer_authed_json_bytes::<Vec<TxConfirmObservation>>(
                    &client,
                    &endpoint,
                    headers,
                    body,
                    sub_timeout,
                )
                .await?;
                (list.len() <= max_tx_obs).then_some(list)
            });
        }

        let mut all_obs = local_obs;
        let _ = tokio::time::timeout(sub_timeout, async {
            while let Some(res) = set.join_next().await {
                if let Ok(Some(list)) = res {
                    all_obs.extend(list);
                }
            }
        })
        .await;
        set.abort_all();
        Ok(all_obs)
    }

    async fn collect_tx_observations_matching(
        &self,
        txids: &[Hash32],
        pred: impl Fn(&TxConfirmObservation) -> bool + Send + 'static,
    ) -> FedResult<BTreeMap<Hash32, BTreeMap<u8, TxConfirmObservation>>> {
        let fed_id = self.engine.federation_id();
        let all_obs = self.fetch_raw_tx_observations(txids).await?;
        self.run_blocking_ok(move |eng| {
            let mut obs_by_txid: BTreeMap<Hash32, BTreeMap<u8, TxConfirmObservation>> =
                BTreeMap::new();
            for obs in all_obs {
                if obs.federation_id == fed_id && pred(&obs) {
                    let bucket = obs_by_txid.entry(obs.l1_txid).or_default();
                    if !bucket.contains_key(&obs.guardian_id) && obs.verify(eng.quorum()).is_ok() {
                        bucket.insert(obs.guardian_id, obs);
                    }
                }
            }
            obs_by_txid
        })
        .await
    }

    /// Ensure a committed melt batch (`is_anti_zombie = false`) or anti-zombie invalidation sweep
    /// (`is_anti_zombie = true`) is present on L1 (checking WAL `get_tx` before signing AND right
    /// before `submit_tx`), isolating all errors per-batch so callers never abort sibling phases.
    /// Returns `true` when the tx is confirmed present on L1 (already submitted or freshly sent).
    async fn ensure_melt_tx_submitted(
        &self,
        batch_id: &str,
        expected_txid: Hash32,
        is_anti_zombie: bool,
        log_ctx: &str,
    ) -> bool {
        let threshold = self.engine.quorum().threshold as usize;
        let already_on_l1 = match self
            .run_blocking(move |eng| eng.rpc().get_tx(&expected_txid))
            .await
        {
            Ok(opt) => opt.is_some(),
            Err(e) => {
                eprintln!("[scruple-mint] {log_ctx} get_tx error for {batch_id}: {e}");
                return false;
            }
        };
        if already_on_l1 {
            return true;
        }

        let partials = match self
            .collect_partial_sigs(batch_id, expected_txid, is_anti_zombie)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                eprintln!(
                    "[scruple-mint] {log_ctx} collect_partial_sigs error for {batch_id}: {e}"
                );
                return false;
            }
        };
        if partials.len() < threshold {
            return false;
        }

        let bid_asm = batch_id.to_string();
        match self
            .run_blocking(move |eng| {
                let (txid, raw_tx) = if is_anti_zombie {
                    eng.verify_and_assemble_anti_zombie_sweep(&bid_asm, &partials)?
                } else {
                    eng.verify_and_assemble_melt_batch(&bid_asm, &partials)?
                };
                if eng.rpc().get_tx(&txid)?.is_none() {
                    let signed_tx = Transaction::from_bytes(&raw_tx)?;
                    let fast_fluff = if is_anti_zombie {
                        true
                    } else {
                        eng.batch_has_immediate_melt(&bid_asm).unwrap_or(false)
                    };
                    let _ = eng.rpc().submit_tx(&signed_tx, fast_fluff)?;
                }
                Ok(txid)
            })
            .await
        {
            Ok(_txid) => true,
            Err(e) => {
                eprintln!("[scruple-mint] {log_ctx} submit_tx error for {batch_id}: {e}");
                false
            }
        }
    }

    /// Decentralized melt batching, WAL `get_tx` reconciliation, single-key SQIsign partial
    /// signature assembly, distributed anti-zombie timeout recovery, and quorum L1 confirmation
    /// (C3 + C4 per-batch error isolation & `Broadcasting` recovery + M2 `list_active_melt_batches`).
    pub async fn tick_distributed_melts(&self) -> FedResult<DistributedMeltReport> {
        let _ = self.sync_from_peers().await;
        let threshold = self.engine.quorum().threshold as usize;

        let _ = self
            .run_blocking(|eng| eng.sync_vault_utxos_from_l1())
            .await;

        let mut report = DistributedMeltReport::default();

        // M2: O(active) query via `list_active_melt_batches()` instead of scanning `BFT_LOG_TABLE`!
        let mut active = self
            .run_blocking(|eng| eng.list_active_melt_batches())
            .await?;

        // Phase A: Propose a new melt batch if no batch is currently `Broadcasting` and we are leader.
        let has_broadcasting = active
            .iter()
            .any(|b| b.state == MeltBatchState::Broadcasting);
        if !has_broadcasting && self.is_current_leader().await {
            if let Some(action) = self
                .run_blocking(|eng| eng.build_melt_batch_proposal_action())
                .await?
            {
                match self.execute_leader_only_action(action).await {
                    Ok(Some(BftActionOutcome::MeltBatchProposed { .. })) => {
                        report.batches_proposed += 1;
                    }
                    Ok(_) | Err(FedError::Conflict(_)) => {}
                    Err(e) => return Err(e),
                }
                active = self
                    .run_blocking(|eng| eng.list_active_melt_batches())
                    .await?;
            }
        }

        // Phase B: Reconcile `Broadcasting` batches (C3 + C4 per-batch error isolation).
        report.batches_broadcast = self.reconcile_broadcasting_melt_batches(&active).await?;
        if report.batches_broadcast > 0 {
            active = self
                .run_blocking(|eng| eng.list_active_melt_batches())
                .await?;
        }

        // Phase C: Distributed Anti-Zombie Timeout Recovery (C3C + C4).
        let timeout_secs = self.engine.config().l1_policy.melt_timeout_secs;
        let now_ts = self
            .run_blocking(|eng| eng.info().map(|i| i.epoch_timestamp))
            .await?;

        let timed_out_candidates: Vec<&StoredMeltBatch> = active
            .iter()
            .filter(|b| {
                matches!(
                    b.state,
                    MeltBatchState::Broadcasting | MeltBatchState::Broadcast
                ) && now_ts.saturating_sub(b.broadcast_epoch_ts) >= timeout_secs
            })
            .collect();

        if !timed_out_candidates.is_empty() && self.is_current_leader().await {
            let candidate_txids: Vec<Hash32> =
                timed_out_candidates.iter().map(|b| b.l1_txid).collect();
            let mut unconf_by_txid = self
                .collect_tx_observations_matching(&candidate_txids, |o| {
                    !o.confirmed && o.confirmations == 0
                })
                .await?;

            for batch in timed_out_candidates {
                if !self.is_current_leader().await {
                    break;
                }
                let Some(by_guardian) = unconf_by_txid.remove(&batch.l1_txid) else {
                    continue;
                };
                if by_guardian.len() < threshold {
                    continue;
                }
                let unconf_obs: Vec<TxConfirmObservation> = by_guardian.into_values().collect();
                let bid_az = batch.batch_id.clone();
                if let Some(az_action) = self
                    .run_blocking(move |eng| {
                        eng.build_anti_zombie_proposal_action(&bid_az, unconf_obs)
                    })
                    .await?
                {
                    match self.execute_leader_only_action(az_action).await {
                        Ok(Some(BftActionOutcome::AntiZombieSweepProposed { .. })) => {
                            report.batches_invalidating += 1;
                        }
                        Ok(_) | Err(FedError::Conflict(_)) => {}
                        Err(e) => {
                            eprintln!(
                                "[scruple-mint] distributed ProposeAntiZombieSweep error for {}: {e}",
                                batch.batch_id
                            );
                        }
                    }
                }
            }
        }

        if report.batches_invalidating > 0 {
            active = self
                .run_blocking(|eng| eng.list_active_melt_batches())
                .await?;
        }

        // For any `Invalidating` batch, ensure the anti-zombie sweep tx is partial-signed,
        // assembled, and broadcast on L1 (C3 + C4 per-batch error isolation).
        for batch in active
            .iter()
            .filter(|b| b.state == MeltBatchState::Invalidating)
        {
            if let Some(inv_txid) = batch.invalidation_txid {
                let _ = self
                    .ensure_melt_tx_submitted(&batch.batch_id, inv_txid, true, "anti-zombie")
                    .await;
            }
        }

        // Phase D: Confirm `Broadcasting | Broadcast | Invalidating` melt batches AND refund
        // confirmed `Invalidating` batches (already synced at top of tick!).
        let (confirmed, refunded) = self
            .reconcile_l1_melt_confirmations_and_refunds(false)
            .await?;
        report.batches_confirmed = confirmed;
        report.batches_refunded = refunded;

        Ok(report)
    }

    /// Collect partial SQIsign signatures, submit to L1 if not already present, and commit
    /// `MarkMeltBroadcast` for any active `Broadcasting` melt batch when this guardian is leader.
    pub async fn tick_distributed_broadcast_melts(&self) -> FedResult<usize> {
        let _ = self.sync_from_peers().await;
        if !self.is_current_leader().await {
            return Ok(0);
        }
        let active = self
            .run_blocking(|eng| eng.list_active_melt_batches())
            .await?;
        self.reconcile_broadcasting_melt_batches(&active).await
    }

    async fn reconcile_broadcasting_melt_batches(
        &self,
        active: &[StoredMeltBatch],
    ) -> FedResult<usize> {
        let mut broadcast_count = 0usize;
        for batch in active
            .iter()
            .filter(|b| b.state == MeltBatchState::Broadcasting)
        {
            if !self.is_current_leader().await {
                break;
            }
            if !self
                .ensure_melt_tx_submitted(
                    &batch.batch_id,
                    batch.l1_txid,
                    false,
                    "distributed melt Phase B",
                )
                .await
            {
                continue;
            }
            match self
                .execute_leader_only_action(BftAction::MarkMeltBroadcast {
                    batch_id: batch.batch_id.clone(),
                    l1_txid: batch.l1_txid,
                })
                .await
            {
                Ok(Some(_)) => broadcast_count += 1,
                Ok(None) | Err(FedError::Conflict(_)) => {}
                Err(e) => {
                    eprintln!("[scruple-mint] distributed melt MarkMeltBroadcast error: {e}");
                }
            }
        }
        Ok(broadcast_count)
    }

    /// Collect `TxConfirmObservation`s across guardians (`POST /internal/v1/bft/tx-obs`) for every
    /// `Broadcasting | Broadcast | Invalidating` melt batch and commit `ConfirmMeltBatch` (or
    /// `RefundMeltBatch`) once `>= M` distinct guardians confirm `>= standard_confirmations`.
    pub async fn tick_distributed_l1_confirmations(&self) -> FedResult<usize> {
        let (confirmed, _refunded) = self
            .reconcile_l1_melt_confirmations_and_refunds(true)
            .await?;
        Ok(confirmed)
    }

    async fn reconcile_l1_melt_confirmations_and_refunds(
        &self,
        sync_first: bool,
    ) -> FedResult<(usize, usize)> {
        if sync_first {
            let _ = self.sync_from_peers().await;
        }
        if !self.is_current_leader().await {
            return Ok((0, 0));
        }
        let threshold = self.engine.quorum().threshold as usize;
        let std_confs = self.engine.config().l1_policy.standard_confirmations;

        let active = self
            .run_blocking(|eng| eng.list_active_melt_batches())
            .await?;

        // C3C: Poll original `l1_txid` for ALL `Broadcasting | Broadcast | Invalidating` batches.
        let original_melt_batches: Vec<(String, Hash32)> = active
            .iter()
            .filter(|b| {
                matches!(
                    b.state,
                    MeltBatchState::Broadcasting
                        | MeltBatchState::Broadcast
                        | MeltBatchState::Invalidating
                )
            })
            .map(|b| (b.batch_id.clone(), b.l1_txid))
            .collect();
        let invalidating_batches: Vec<(String, Hash32)> = active
            .iter()
            .filter(|b| b.state == MeltBatchState::Invalidating)
            .filter_map(|b| b.invalidation_txid.map(|txid| (b.batch_id.clone(), txid)))
            .collect();

        if original_melt_batches.is_empty() && invalidating_batches.is_empty() {
            return Ok((0, 0));
        }

        let txids: Vec<Hash32> = original_melt_batches
            .iter()
            .chain(invalidating_batches.iter())
            .map(|(_, txid)| *txid)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let mut obs_by_txid = self
            .collect_tx_observations_matching(&txids, move |o| {
                o.confirmed && o.confirmations >= std_confs
            })
            .await?;

        let mut confirmed_count = 0usize;
        for (batch_id, l1_txid) in original_melt_batches {
            if !self.is_current_leader().await {
                break;
            }
            let Some(by_guardian) = obs_by_txid.remove(&l1_txid) else {
                continue;
            };
            if by_guardian.len() < threshold {
                continue;
            }
            let observations: Vec<TxConfirmObservation> = by_guardian.into_values().collect();
            let confirmations = observations
                .iter()
                .map(|o| o.confirmations)
                .min()
                .unwrap_or(std_confs);
            match self
                .execute_leader_only_action(BftAction::ConfirmMeltBatch {
                    batch_id,
                    confirmations,
                    observations,
                })
                .await
            {
                Ok(Some(_)) => confirmed_count += 1,
                Ok(None) | Err(FedError::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
        }

        let mut refunded_count = 0usize;
        for (batch_id, invalidation_txid) in invalidating_batches {
            if !self.is_current_leader().await {
                break;
            }
            let Some(by_guardian) = obs_by_txid.remove(&invalidation_txid) else {
                continue;
            };
            if by_guardian.len() < threshold {
                continue;
            }
            let observations: Vec<TxConfirmObservation> = by_guardian.into_values().collect();
            match self
                .execute_leader_only_action(BftAction::RefundMeltBatch {
                    batch_id,
                    invalidation_txid,
                    observations,
                })
                .await
            {
                Ok(Some(_)) => refunded_count += 1,
                Ok(None) | Err(FedError::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
        }

        Ok((confirmed_count, refunded_count))
    }

    /// Collect epoch-bound signed wall-clock samples from `>= M` guardians
    /// (`GET /internal/v1/bft/clock-sample?epoch_seq=<next_seq>`, C4 + H5 short timeout + early
    /// quorum break + M1) and advance the BFT median consensus clock via `BftAction::AdvanceClock`.
    pub async fn tick_distributed_clock(&self) -> FedResult<Option<u64>> {
        if !self.is_current_leader().await {
            return Ok(None);
        }
        let local_id = self.local_guardian_id()?;
        let fed_id = self.engine.federation_id();
        let threshold = self.engine.quorum().threshold;
        let max_step = self.engine.config().max_clock_step_secs;
        let sub_timeout = self.sub_rpc_timeout;

        let now_unix = unix_now_secs();
        if now_unix == 0 {
            return Ok(None);
        }

        let (next_seq, current_ts, local_sample) = self
            .run_blocking(move |eng| {
                let replica = eng.bft_replica_state()?;
                let next_seq = replica.current_epoch_seq + 1;
                let ts = eng.info()?.epoch_timestamp;
                let sample = eng.sign_local_clock_sample_for_epoch(next_seq, now_unix)?;
                Ok((next_seq, ts, sample))
            })
            .await?;

        let path_and_query = format!("/internal/v1/bft/clock-sample?epoch_seq={next_seq}");
        let peers = self.remote_peers(local_id);
        let target_gids: Vec<u8> = peers.iter().map(|(gid, _)| *gid).collect();
        let header_batch = self
            .build_peer_auth_headers_batch(&target_gids, "GET", &path_and_query, &[])
            .await
            .unwrap_or_default();
        let mut set = JoinSet::new();
        for ((_gid, url), headers) in peers.iter().zip(header_batch) {
            let client = self.http.clone();
            let endpoint = format!("{url}{path_and_query}");
            set.spawn(async move {
                get_peer_authed_json::<ClockSampleResponse>(
                    &client,
                    &endpoint,
                    headers,
                    sub_timeout,
                )
                .await
            });
        }

        let mut by_guardian: BTreeMap<u8, (u64, Vec<u8>)> = BTreeMap::new();
        by_guardian.insert(local_sample.0, (local_sample.1, local_sample.2));
        let _ = tokio::time::timeout(sub_timeout, async {
            while by_guardian.len() < threshold as usize {
                let Some(res) = set.join_next().await else {
                    break;
                };
                if let Ok(Some(sample)) = res {
                    if sample.epoch_seq != next_seq || by_guardian.contains_key(&sample.guardian_id)
                    {
                        continue;
                    }
                    let gid = sample.guardian_id;
                    let ts = sample.timestamp_unix;
                    let sig = sample.sig.clone();
                    let ok = self
                        .run_blocking_ok(move |eng| {
                            let digest = clock_sample_digest(&fed_id, next_seq, gid, ts);
                            eng.quorum().verify_single_sig(gid, &digest, &sig).is_ok()
                        })
                        .await
                        .unwrap_or(false);
                    if ok {
                        by_guardian.insert(sample.guardian_id, (sample.timestamp_unix, sample.sig));
                    }
                }
            }
        })
        .await;
        set.abort_all();

        if by_guardian.len() < threshold as usize {
            return Ok(None);
        }

        let valid_timestamps: Vec<u64> = by_guardian.values().map(|(ts, _)| *ts).collect();
        let mut sim = ConsensusClock::new(current_ts, max_step);
        let next_ts = sim.advance(&valid_timestamps, threshold)?;
        if next_ts <= current_ts {
            return Ok(None);
        }

        let samples: Vec<(u8, u64, Vec<u8>)> = by_guardian
            .into_iter()
            .map(|(gid, (ts, sig))| (gid, ts, sig))
            .collect();

        match self
            .execute_leader_only_action(BftAction::AdvanceClock {
                epoch_timestamp: next_ts,
                samples,
            })
            .await
        {
            Ok(Some(BftActionOutcome::ClockAdvanced { epoch_timestamp })) => {
                Ok(Some(epoch_timestamp))
            }
            Ok(Some(_)) => Ok(Some(next_ts)),
            Ok(None) | Err(FedError::InvalidRequest(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Drive one starvation-free leader pass for the distributed L1 sync loop.
    pub async fn tick_distributed_l1_sync_leader(
        &self,
        clock_max_lag_secs: u64,
    ) -> DistributedSyncTickReport {
        self.tick_distributed_l1_sync_leader_with_melts(clock_max_lag_secs, None)
            .await
    }

    /// Starvation-free distributed leader sync pass:
    /// - Bootstraps genesis `epoch_timestamp == 0` and interleaves `AdvanceClock` on even epochs
    ///   when the consensus clock lags wall time by `>= clock_max_lag_secs`;
    /// - Rotates priority across L1 melt confirmations, deposit observation consensus,
    ///   `Broadcasting` melt submission, and (when `melt_batch_interval_secs` is `Some`) due
    ///   `Immediate` / `Batched` melt batch proposals & timeout recovery so neither `AdvanceClock`
    ///   nor round-robin leader rotation can starve pending melts;
    /// - Falls back to `AdvanceClock` as an idle heartbeat only if this guardian is still leader
    ///   after checking all work slots.
    pub async fn tick_distributed_l1_sync_leader_with_melts(
        &self,
        clock_max_lag_secs: u64,
        melt_batch_interval_secs: Option<u64>,
    ) -> DistributedSyncTickReport {
        let mut report = DistributedSyncTickReport::default();
        if !self.is_current_leader().await {
            return report;
        }

        let (next_seq, current_ts) = match self
            .run_blocking(|eng| {
                let replica = eng.bft_replica_state()?;
                let ts = eng.info()?.epoch_timestamp;
                Ok((replica.current_epoch_seq + 1, ts))
            })
            .await
        {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[scruple-mint] distributed sync state error: {e}");
                return report;
            }
        };

        let now_unix = unix_now_secs();
        let max_lag = clock_max_lag_secs.max(1);
        let clock_needs_bootstrap = current_ts == 0;
        let clock_is_stale =
            now_unix > current_ts && now_unix.saturating_sub(current_ts) >= max_lag;

        let mut clock_attempted = false;
        if clock_needs_bootstrap || (clock_is_stale && next_seq % 2 == 0) {
            clock_attempted = true;
            match self.tick_distributed_clock().await {
                Ok(ts) => report.clock_advanced_to = ts,
                Err(e) => eprintln!("[scruple-mint] distributed clock sync error: {e}"),
            }
        }

        // Rotate L1 work priority across epochs using global `next_seq % slots` so no single work
        // class (confirmations, deposits, broadcasts, or due melt batches) can starve another.
        let slots: usize = if melt_batch_interval_secs.is_some() {
            4
        } else {
            3
        };
        let start = (next_seq as usize) % slots;
        for offset in 0..slots {
            if !self.is_current_leader().await {
                break;
            }
            match (start + offset) % slots {
                0 => match self.tick_distributed_l1_confirmations().await {
                    Ok(n) => report.melts_confirmed = n,
                    Err(e) => {
                        eprintln!(
                            "[scruple-mint] distributed L1 confirmation consensus error: {e}"
                        );
                    }
                },
                1 => match self.tick_distributed_deposits().await {
                    Ok(dep) => report.deposits_confirmed = dep.quotes_confirmed,
                    Err(e) => {
                        eprintln!("[scruple-mint] distributed deposit consensus error: {e}");
                    }
                },
                2 => match self.tick_distributed_broadcast_melts().await {
                    Ok(n) => report.melts_broadcast = n,
                    Err(e) => {
                        eprintln!("[scruple-mint] distributed melt broadcast error: {e}");
                    }
                },
                3 => {
                    let Some(interval_secs) = melt_batch_interval_secs else {
                        continue;
                    };
                    let has_due = match self
                        .run_blocking(move |eng| eng.has_due_melt_work(interval_secs))
                        .await
                    {
                        Ok(due) => due,
                        Err(e) => {
                            eprintln!("[scruple-mint] distributed melt readiness check error: {e}");
                            false
                        }
                    };
                    if has_due {
                        match self.tick_distributed_melts().await {
                            Ok(rep) => {
                                report.melts_proposed += rep.batches_proposed;
                                report.melts_broadcast += rep.batches_broadcast;
                            }
                            Err(e) => {
                                eprintln!("[scruple-mint] distributed melt batch error: {e}");
                            }
                        }
                    }
                }
                _ => unreachable!(),
            }
        }

        if !clock_attempted && clock_is_stale && self.is_current_leader().await {
            match self.tick_distributed_clock().await {
                Ok(ts) => report.clock_advanced_to = ts,
                Err(e) => eprintln!("[scruple-mint] distributed clock sync error: {e}"),
            }
        }

        report
    }

    /// Return `true` when this guardian is currently the expected round-robin leader for the next
    /// uncommitted epoch.
    pub async fn is_current_leader(&self) -> bool {
        let Ok(local_id) = self.local_guardian_id() else {
            return false;
        };
        let Ok(replica) = self.replica_state().await else {
            return false;
        };
        let next_seq = replica.current_epoch_seq + 1;
        let (view, _) = self.effective_view(next_seq, replica.current_view);
        self.engine.expected_leader(next_seq, view) == local_id
    }
}

fn map_error_body_to_fed_error(body: ErrorBody) -> FedError {
    match body.code {
        codes::NOT_FOUND => FedError::NotFound(body.detail),
        codes::CONFLICT => FedError::Conflict(body.detail),
        codes::NULLIFIER_ALREADY_SPENT => FedError::NullifierAlreadySpent,
        codes::NULLIFIER_PENDING => FedError::NullifierPending,
        codes::STARK_VERIFICATION_FAILED => FedError::StarkVerificationFailed(body.detail),
        codes::LOCK_VERIFICATION_FAILED => FedError::LockVerificationFailed(body.detail),
        codes::MINT_AUTH_FAILED => FedError::MintAuthFailed(body.detail),
        codes::INVALID_ANCHOR_ROOT => FedError::InvalidAnchorRoot(0),
        codes::QUOTE_EXPIRED => FedError::QuoteExpired,
        codes::PAYMENT_REQUIRED => FedError::QuoteNotPaid(MintQuoteState::Unpaid),
        codes::INSUFFICIENT_HOT_LIQUIDITY => FedError::InsufficientHotLiquidity {
            required: 0,
            available: 0,
        },
        codes::CIRCUIT_BREAKER_TRIPPED => FedError::CircuitBreakerTripped(body.detail),
        codes::FEDERATION_MIGRATING => FedError::FederationMigrating,
        codes::SERVICE_UNAVAILABLE | codes::RATE_LIMITED => FedError::PolicyViolation(body.detail),
        codes::INTERNAL_ERROR => FedError::Quorum(body.detail),
        _ => FedError::InvalidRequest(body.detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h02_replay_cache_fails_closed_never_evicts_unexpired_and_isolates_per_guardian() {
        let mut cache = ReplayCache::with_limits(5, 3);
        let now = 1_750_000_000u64;

        // Guardian 1 fills its per-guardian cap (3 entries).
        for i in 0..3u8 {
            let mut nonce = [0u8; 16];
            nonce[0] = i;
            cache.check_and_record(1, now, nonce, now).unwrap();
        }
        assert_eq!(cache.len(), 3);

        // 4th fresh nonce from guardian 1 MUST fail closed with PolicyViolation (never evict entry 0).
        let err = cache
            .check_and_record(1, now, [99u8; 16], now)
            .expect_err("per-guardian cap must fail closed");
        assert!(matches!(err, FedError::PolicyViolation(_)));

        // Replaying guardian 1's earliest unexpired nonce [0; 16] MUST still be rejected as Quorum duplicate!
        let dup = cache
            .check_and_record(1, now, [0u8; 16], now)
            .expect_err("earliest unexpired nonce must NEVER be evicted");
        assert!(matches!(dup, FedError::Quorum(_)));

        // Guardian 2 is isolated from guardian 1's cap and can fill the remaining 2 global slots.
        cache.check_and_record(2, now, [10u8; 16], now).unwrap();
        cache.check_and_record(2, now, [11u8; 16], now).unwrap();
        assert_eq!(cache.len(), 5);

        // Global cap (5) reached: even guardian 3 fails closed rather than evicting unexpired nonces!
        let global_err = cache
            .check_and_record(3, now, [20u8; 16], now)
            .expect_err("global cap must fail closed when full of unexpired entries");
        assert!(matches!(global_err, FedError::PolicyViolation(_)));
        assert_eq!(cache.len(), 5);

        // At `now + PEER_REPLAY_WINDOW_SECS` (still within acceptance window), entries MUST NOT expire yet.
        let boundary = now + PEER_REPLAY_WINDOW_SECS;
        assert!(matches!(
            cache.check_and_record(3, boundary, [21u8; 16], boundary),
            Err(FedError::PolicyViolation(_))
        ));

        // Strictly past `now + PEER_REPLAY_WINDOW_SECS` (`+1`), old entries expire cleanly and new ones succeed.
        let after_window = now + PEER_REPLAY_WINDOW_SECS + 1;
        cache
            .check_and_record(1, after_window, [99u8; 16], after_window)
            .unwrap();
        assert_eq!(cache.len(), 1);
    }
}
