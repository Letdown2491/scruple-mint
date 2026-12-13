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
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rand::RngCore;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::task::JoinSet;

use scruple_cash_core::{
    GuardianSignature, Hash32, MeltQuoteRequest, MintQuote, MintQuoteRequest, MintQuoteState,
};
use scruple_mint_fed::{
    b64_bytes, bft_msg_digest, clock_sample_digest, verify_view_change_quorum, BftAction,
    BftActionOutcome, BftLogEntry, BftProposal, CommitQc, CommitVote, ConsensusClock,
    DepositObservation, FastConfReorgObservation, FedError, FedResult, FederationEngine,
    GovernanceActionKind, GovernanceCert, GuardianQuorum, MeltBatchState, MeltPartialSig,
    PreCommitQc, PreCommitRequest, PreCommitVote, PrepareQc, PrepareVote, ScrupleL1Rpc,
    StarkVerifier, StoredMeltBatch, Transaction, TxConfirmObservation, VerifiedHighQc,
    ViewChangeMsg, DEFAULT_MAX_DEPOSIT_OBS_PER_POLL, MAX_VIEW_JUMP,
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

/// Maximum tracked replay nonces in memory (bounded against memory DoS).
const MAX_REPLAY_CACHE_ENTRIES: usize = 16_384;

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
/// epoch progress is observed from the current leader (H5).
pub const DEFAULT_LEADER_INACTIVITY_TIMEOUT: Duration = Duration::from_secs(15);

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

/// Compute canonical ML-DSA-65 digest for authenticated peer GET headers (`x-bft-*`, C4).
pub fn peer_auth_header_digest(
    federation_id: &Hash32,
    guardian_id: u8,
    timestamp_unix: u64,
    nonce: &[u8; 16],
    path_and_query: &str,
) -> Hash32 {
    let mut buf = Vec::with_capacity(32 + 1 + 8 + 16 + 4 + path_and_query.len());
    buf.extend_from_slice(federation_id);
    buf.push(guardian_id);
    buf.extend_from_slice(&timestamp_unix.to_le_bytes());
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(&(path_and_query.len() as u32).to_le_bytes());
    buf.extend_from_slice(path_and_query.as_bytes());
    bft_msg_digest(PEER_TAG_AUTH_HEADER, &buf)
}

/// Bounded in-memory replay cache rejecting duplicate `(guardian_id, nonce)` pairs within
/// `±PEER_REPLAY_WINDOW_SECS` (C4).
#[derive(Debug, Default)]
pub struct ReplayCache {
    seen: BTreeMap<(u8, [u8; 16]), u64>,
}

impl ReplayCache {
    /// Validate timestamp freshness (`|now - ts| <= PEER_REPLAY_WINDOW_SECS`) and ensure
    /// `(guardian_id, nonce)` has not already been seen; records the nonce on success.
    pub fn check_and_record(
        &mut self,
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

        let expiry_cutoff = now_unix.saturating_sub(PEER_REPLAY_WINDOW_SECS.saturating_mul(2));
        if self.seen.len() >= MAX_REPLAY_CACHE_ENTRIES {
            self.seen.retain(|_, ts| *ts >= expiry_cutoff);
            while self.seen.len() >= MAX_REPLAY_CACHE_ENTRIES {
                if let Some((&oldest_key, _)) = self.seen.iter().min_by_key(|(_, &ts)| ts) {
                    self.seen.remove(&oldest_key);
                } else {
                    break;
                }
            }
        }

        let key = (guardian_id, nonce);
        if self.seen.contains_key(&key) {
            return Err(FedError::Quorum(format!(
                "replayed peer request nonce from guardian {guardian_id}"
            )));
        }
        self.seen.insert(key, timestamp_unix);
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
        buf.extend_from_slice(&self.federation_id);
        buf.push(self.from_guardian_id);
        buf.extend_from_slice(&self.timestamp_unix.to_le_bytes());
        buf.extend_from_slice(&self.nonce);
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
        buf.extend_from_slice(&self.federation_id);
        buf.push(self.from_guardian_id);
        buf.extend_from_slice(&self.timestamp_unix.to_le_bytes());
        buf.extend_from_slice(&self.nonce);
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
    Outcome(BftActionOutcome),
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
#[derive(Debug, Default)]
struct ProposalCache {
    entries: VecDeque<(Hash32, BftProposal)>,
}

impl ProposalCache {
    fn insert(&mut self, hash: Hash32, proposal: BftProposal) {
        if self.entries.iter().any(|(h, _)| h == &hash) {
            return;
        }
        if self.entries.len() >= MAX_CACHED_PROPOSALS {
            self.entries.pop_front();
        }
        self.entries.push_back((hash, proposal));
    }

    fn get(&self, hash: &Hash32) -> Option<BftProposal> {
        self.entries
            .iter()
            .rev()
            .find(|(h, _)| h == hash)
            .map(|(_, p)| p.clone())
    }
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
    commit_lock: Mutex<()>,
    view_state: Mutex<LocalViewState>,
    view_change_votes: Mutex<BTreeMap<(u64, u64), BTreeMap<u8, ViewChangeMsg>>>,
    replay_cache: Mutex<ReplayCache>,
    progress_state: Mutex<LeaderProgressState>,
    proposal_cache: Mutex<ProposalCache>,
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
            commit_lock: Mutex::new(()),
            view_state: Mutex::new(LocalViewState::default()),
            view_change_votes: Mutex::new(BTreeMap::new()),
            replay_cache: Mutex::new(ReplayCache::default()),
            progress_state: Mutex::new(LeaderProgressState {
                last_epoch_seq: initial_seq,
                last_progress_at: Instant::now(),
                stalled_views: BTreeMap::new(),
                last_lazy_sync_at: None,
            }),
            proposal_cache: Mutex::new(ProposalCache::default()),
        })
    }

    /// Cache a verified Phase-1 `BftProposal` keyed by its `envelope_digest()` so Phases 2 & 3
    /// (`PreCommit` and `Commit`) can reference it by hash without re-sending STARK proofs.
    pub async fn cache_proposal(&self, prop_hash: Hash32, proposal: BftProposal) {
        self.proposal_cache.lock().await.insert(prop_hash, proposal);
    }

    /// Look up a recently cached Phase-1 `BftProposal` by its `envelope_digest()`.
    pub async fn get_cached_proposal(&self, prop_hash: &Hash32) -> Option<BftProposal> {
        self.proposal_cache.lock().await.get(prop_hash)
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
            let mut ps = self.progress_state.lock().await;
            if let Some(last) = ps.last_lazy_sync_at {
                if last.elapsed() < min_interval {
                    return 0;
                }
            }
            ps.last_lazy_sync_at = Some(Instant::now());
        }
        self.sync_from_peers().await.unwrap_or(0)
    }

    async fn note_epoch_progress(&self, epoch_seq: u64) {
        let mut ps = self.progress_state.lock().await;
        if epoch_seq > ps.last_epoch_seq {
            ps.last_epoch_seq = epoch_seq;
            ps.last_progress_at = Instant::now();
            ps.stalled_views.retain(|&(seq, _), _| seq > epoch_seq);
        }
    }

    async fn record_leader_stall(&self, next_seq: u64, view: u64) {
        let mut ps = self.progress_state.lock().await;
        ps.stalled_views.retain(|&(seq, _), _| seq >= next_seq);
        ps.stalled_views.insert((next_seq, view), Instant::now());
    }

    async fn is_leader_stalled(&self, next_seq: u64, view: u64) -> bool {
        let ps = self.progress_state.lock().await;
        if ps.stalled_views.contains_key(&(next_seq, view)) {
            return true;
        }
        ps.last_progress_at.elapsed() >= self.leader_inactivity_timeout
    }

    /// H5 censoring-leader watchdog: if `current_epoch_seq` has not advanced past
    /// `leader_inactivity_timeout` and another guardian is currently expected leader, initiate a
    /// quorum view-change to `view + 1` (without letting `/clock-sample` `200 OK` veto failover!).
    pub async fn check_leader_watchdog(&self) -> FedResult<bool> {
        let local_id = self.local_guardian_id()?;
        let eng = Arc::clone(&self.engine);
        let replica = tokio::task::spawn_blocking(move || eng.bft_replica_state())
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
        self.note_epoch_progress(replica.current_epoch_seq).await;

        let next_seq = replica.current_epoch_seq + 1;
        let (cur_view, _) = self.effective_view(next_seq, replica.current_view).await;
        let leader = self.engine.expected_leader(next_seq, cur_view);
        if leader == local_id {
            return Ok(false);
        }

        let stalled = self.is_leader_stalled(next_seq, cur_view).await;
        if !stalled {
            return Ok(false);
        }
        self.record_leader_stall(next_seq, cur_view).await;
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

    /// Build ML-DSA-65 signed `x-bft-*` authentication headers for a peer GET request (offloaded
    /// to `spawn_blocking`, C4 + M1).
    pub async fn build_peer_auth_headers(&self, path_and_query: &str) -> FedResult<HeaderMap> {
        let local_id = self.local_guardian_id()?;
        let eng = Arc::clone(&self.engine);
        let pq = path_and_query.to_string();
        let (ts, nonce, sig_hex) = tokio::task::spawn_blocking(move || {
            let ts = unix_now_secs();
            let nonce = random_nonce16();
            let digest = peer_auth_header_digest(&eng.federation_id(), local_id, ts, &nonce, &pq);
            let sig = eng.quorum().sign_local_digest(&digest)?;
            Ok::<_, FedError>((ts, nonce, hex::encode(sig.signature)))
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static(HEADER_BFT_GUARDIAN_ID),
            HeaderValue::from_str(&local_id.to_string())
                .map_err(|e| FedError::InvalidRequest(e.to_string()))?,
        );
        headers.insert(
            HeaderName::from_static(HEADER_BFT_TIMESTAMP),
            HeaderValue::from_str(&ts.to_string())
                .map_err(|e| FedError::InvalidRequest(e.to_string()))?,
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

    /// Verify ML-DSA-65 `x-bft-*` authentication headers and replay nonce on an incoming peer GET
    /// request (C4 + M1).
    pub async fn verify_peer_auth_headers(
        &self,
        headers: &HeaderMap,
        path_and_query: &str,
    ) -> FedResult<u8> {
        let gid_str = headers
            .get(HEADER_BFT_GUARDIAN_ID)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| FedError::Quorum(format!("missing {HEADER_BFT_GUARDIAN_ID} header")))?;
        let guardian_id: u8 = gid_str
            .trim()
            .parse()
            .map_err(|_| FedError::Quorum("invalid guardian id header".into()))?;

        let ts_str = headers
            .get(HEADER_BFT_TIMESTAMP)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| FedError::Quorum(format!("missing {HEADER_BFT_TIMESTAMP} header")))?;
        let timestamp_unix: u64 = ts_str
            .trim()
            .parse()
            .map_err(|_| FedError::Quorum("invalid timestamp header".into()))?;

        let nonce_hex = headers
            .get(HEADER_BFT_NONCE)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| FedError::Quorum(format!("missing {HEADER_BFT_NONCE} header")))?;
        let nonce_raw = hex::decode(nonce_hex.trim())
            .map_err(|_| FedError::Quorum("invalid nonce hex header".into()))?;
        let nonce: [u8; 16] = nonce_raw
            .try_into()
            .map_err(|_| FedError::Quorum("nonce header must be 16 bytes".into()))?;

        let sig_hex = headers
            .get(HEADER_BFT_SIG)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| FedError::Quorum(format!("missing {HEADER_BFT_SIG} header")))?;
        let sig_bytes = hex::decode(sig_hex.trim())
            .map_err(|_| FedError::Quorum("invalid signature hex header".into()))?;

        // Check replay window & nonce BEFORE expensive ML-DSA-65 verify? Verify sig FIRST so
        // an attacker cannot poison the replay cache with forged nonces!
        let eng = Arc::clone(&self.engine);
        let pq = path_and_query.to_string();
        tokio::task::spawn_blocking(move || {
            let digest = peer_auth_header_digest(
                &eng.federation_id(),
                guardian_id,
                timestamp_unix,
                &nonce,
                &pq,
            );
            eng.quorum()
                .verify_single_sig(guardian_id, &digest, &sig_bytes)
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        self.record_peer_replay_nonce(guardian_id, timestamp_unix, nonce)
            .await?;
        Ok(guardian_id)
    }

    /// Check timestamp window & record `(guardian_id, nonce)` in the bounded replay cache (C4).
    pub async fn record_peer_replay_nonce(
        &self,
        guardian_id: u8,
        timestamp_unix: u64,
        nonce: [u8; 16],
    ) -> FedResult<()> {
        let mut cache = self.replay_cache.lock().await;
        cache.check_and_record(guardian_id, timestamp_unix, nonce, unix_now_secs())
    }

    async fn effective_view(
        &self,
        next_seq: u64,
        replica_view: u64,
    ) -> (u64, Option<VerifiedHighQc>) {
        let mut vs = self.view_state.lock().await;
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
        let eng = Arc::clone(&self.engine);
        let high_qc = tokio::task::spawn_blocking(move || {
            verify_view_change_quorum(
                eng.quorum(),
                &eng.federation_id(),
                next_seq,
                current_view,
                new_view,
                &msgs,
            )
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let mut vs = self.view_state.lock().await;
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
        let Ok(headers) = self.build_peer_auth_headers(path_and_query).await else {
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
        let eng_ver = Arc::clone(&self.engine);
        let msg_ver = msg.clone();
        let replica = tokio::task::spawn_blocking(move || {
            let fed_id = eng_ver.federation_id();
            if msg_ver.federation_id != fed_id {
                return Err(FedError::Quorum(
                    "ViewChangeMsg federation_id mismatch".into(),
                ));
            }
            msg_ver.verify(eng_ver.quorum())?;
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
                    eng_ver.quorum(),
                    &fed_id,
                    msg_ver.epoch_seq,
                    msg_ver.locked_view,
                    &locked_hash,
                    &pqc.action_digest,
                )?;
            }
            eng_ver.bft_replica_state()
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let next_seq = replica.current_epoch_seq + 1;
        if msg.epoch_seq > next_seq {
            let _ = self.sync_from_peers().await;
        }

        let (cur_view, _) = self.effective_view(next_seq, replica.current_view).await;
        if msg.epoch_seq == next_seq {
            if msg.new_view <= cur_view || msg.new_view > cur_view.saturating_add(MAX_VIEW_JUMP) {
                return Err(FedError::Quorum(format!(
                    "view-change target {} outside allowed range ({cur_view}..={})",
                    msg.new_view,
                    cur_view.saturating_add(MAX_VIEW_JUMP)
                )));
            }

            // Record incoming peer vote.
            let votes_snapshot: Vec<ViewChangeMsg> = {
                let mut votes = self.view_change_votes.lock().await;
                votes.retain(|&(seq, _), _| seq >= next_seq);
                let entry = votes.entry((msg.epoch_seq, msg.new_view)).or_default();
                entry.insert(msg.sender_id, msg.clone());
                entry.values().cloned().collect()
            };

            // Determine whether this honest replica agrees to vote for `msg.new_view`:
            // agree if:
            //   1. we already have >= M-1 votes (quorum can form), OR
            //   2. current leader is not us AND (we observed a leader stall / inactivity past
            //      `leader_inactivity_timeout` OR the leader is unreachable).
            // H5: A censoring leader's `200 OK` on `/clock-sample` MUST NOT veto view-change when
            // leader progress or `/forward` has stalled!
            let threshold = self.engine.quorum().threshold as usize;
            let current_leader = self.engine.expected_leader(next_seq, cur_view);
            let stalled = self.is_leader_stalled(next_seq, cur_view).await;
            let should_vote_for_new_view = votes_snapshot.len() + 1 >= threshold
                || (current_leader != local_id
                    && (stalled || !self.probe_leader_reachable(current_leader).await));

            let ack_view = if should_vote_for_new_view {
                msg.new_view
            } else {
                cur_view
            };
            let eng_ack = Arc::clone(&self.engine);
            let ack = tokio::task::spawn_blocking(move || eng_ack.build_view_change(ack_view))
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

            let all_votes: Vec<ViewChangeMsg> = if should_vote_for_new_view {
                let mut votes = self.view_change_votes.lock().await;
                let entry = votes.entry((msg.epoch_seq, msg.new_view)).or_default();
                entry.insert(local_id, ack.clone());
                entry.values().cloned().collect()
            } else {
                votes_snapshot
            };

            // Advance `view_state` STRICTLY if `>= M` distinct valid votes now exist!
            let effective_view = if all_votes.len() >= threshold {
                match self
                    .apply_verified_view_change_quorum(next_seq, cur_view, msg.new_view, all_votes)
                    .await
                {
                    Ok((v, _)) => v,
                    Err(_) => cur_view,
                }
            } else {
                cur_view
            };

            return Ok(ViewChangeResponse {
                accepted: should_vote_for_new_view,
                current_epoch_seq: replica.current_epoch_seq,
                current_view: effective_view,
                ack,
            });
        }

        let eng_ack = Arc::clone(&self.engine);
        let ack = tokio::task::spawn_blocking(move || eng_ack.build_view_change(cur_view))
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
        Ok(ViewChangeResponse {
            accepted: false,
            current_epoch_seq: replica.current_epoch_seq,
            current_view: cur_view,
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
        let eng = Arc::clone(&self.engine);
        let vc_msg = tokio::task::spawn_blocking(move || eng.build_view_change(new_view))
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let mut collected: BTreeMap<u8, ViewChangeMsg> = BTreeMap::new();
        collected.insert(local_id, vc_msg.clone());
        {
            let mut votes = self.view_change_votes.lock().await;
            let entry = votes.entry((next_seq, new_view)).or_default();
            entry.insert(local_id, vc_msg.clone());
            for (&gid, m) in entry.iter() {
                collected.entry(gid).or_insert_with(|| m.clone());
            }
        }

        let peers = self.remote_peers(local_id);
        let mut set = JoinSet::new();
        for (_gid, url) in peers {
            let client = self.http.clone();
            let payload = vc_msg.clone();
            set.spawn(async move {
                let endpoint = format!("{url}/internal/v1/bft/view-change");
                let resp = client
                    .post(endpoint)
                    .timeout(sub_timeout)
                    .json(&payload)
                    .send()
                    .await
                    .ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                read_bounded_json::<ViewChangeResponse>(resp, DEFAULT_PEER_MAX_BODY_BYTES)
                    .await
                    .ok()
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
                    let eng_v = Arc::clone(&self.engine);
                    let ack_c = ack.clone();
                    let ok =
                        tokio::task::spawn_blocking(move || ack_c.verify(eng_v.quorum()).is_ok())
                            .await
                            .unwrap_or(false);
                    if ok {
                        collected.insert(ack.sender_id, ack.clone());
                        let mut votes = self.view_change_votes.lock().await;
                        votes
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

    /// Execute a public `CreateMintQuote` request through distributed BFT.
    pub async fn execute_create_mint_quote(
        &self,
        req: &MintQuoteRequest,
    ) -> FedResult<BftActionOutcome> {
        let eng = Arc::clone(&self.engine);
        let req_clone = req.clone();
        let action =
            tokio::task::spawn_blocking(move || eng.build_create_mint_quote_action(&req_clone))
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
        self.execute_action(action).await
    }

    /// Execute a public `CreateMeltQuote` request through distributed BFT.
    pub async fn execute_create_melt_quote(
        &self,
        req: MeltQuoteRequest,
    ) -> FedResult<BftActionOutcome> {
        let eng = Arc::clone(&self.engine);
        let action = tokio::task::spawn_blocking(move || eng.build_create_melt_quote_action(req))
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
        self.execute_action(action).await
    }

    /// Check local idempotency caches (`cached_mint_response`, `cached_swap_response`,
    /// `cached_melt_response`) BEFORE proposing a new BFT epoch (H4).
    async fn lookup_cached_action_outcome(
        &self,
        action: &BftAction,
    ) -> FedResult<Option<BftActionOutcome>> {
        let eng = Arc::clone(&self.engine);
        let act = action.clone();
        tokio::task::spawn_blocking(move || match &act {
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
        .map_err(|e| FedError::Storage(format!("join error: {e}")))?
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

        let eng_ver = Arc::clone(&self.engine);
        let req_ver = req.clone();
        tokio::task::spawn_blocking(move || {
            let fed_id = eng_ver.federation_id();
            if req_ver.federation_id != fed_id {
                return Err(FedError::Quorum(
                    "ForwardActionRequest federation_id mismatch".into(),
                ));
            }
            req_ver.verify(eng_ver.quorum())?;

            // C3: Strict forward whitelist — ONLY legitimate client-initiated actions plus
            // governance actions carrying an operator-quorum GovernanceCert verified up front!
            let next_seq = eng_ver.bft_replica_state()?.current_epoch_seq + 1;
            match &req_ver.action {
                BftAction::CreateMintQuote { .. }
                | BftAction::Mint { .. }
                | BftAction::Swap { .. }
                | BftAction::CreateMeltQuote { .. }
                | BftAction::Melt { .. } => Ok(()),
                BftAction::EnterMigrating {
                    target_fed_id,
                    deadline_unix,
                    gov_cert,
                } => {
                    gov_cert.verify(
                        eng_ver.quorum(),
                        &fed_id,
                        GovernanceActionKind::EnterMigrating,
                        &GovernanceCert::payload_hash_enter_migrating(
                            target_fed_id,
                            *deadline_unix,
                        ),
                        next_seq,
                    )?;
                    if eng_ver.is_gov_cert_used(&gov_cert.digest())? {
                        return Err(FedError::InvalidRequest(
                            "governance certificate already used".into(),
                        ));
                    }
                    Ok(())
                }
                BftAction::ResetCircuitBreaker { gov_cert } => {
                    gov_cert.verify(
                        eng_ver.quorum(),
                        &fed_id,
                        GovernanceActionKind::ResetCircuitBreaker,
                        &GovernanceCert::payload_hash_reset_circuit_breaker(),
                        next_seq,
                    )?;
                    if eng_ver.is_gov_cert_used(&gov_cert.digest())? {
                        return Err(FedError::InvalidRequest(
                            "governance certificate already used".into(),
                        ));
                    }
                    Ok(())
                }
                BftAction::ResetFastConfs { gov_cert } => {
                    gov_cert.verify(
                        eng_ver.quorum(),
                        &fed_id,
                        GovernanceActionKind::ResetFastConfs,
                        &GovernanceCert::payload_hash_reset_fast_confs(),
                        next_seq,
                    )?;
                    if eng_ver.is_gov_cert_used(&gov_cert.digest())? {
                        return Err(FedError::InvalidRequest(
                            "governance certificate already used".into(),
                        ));
                    }
                    Ok(())
                }
                BftAction::RotateTree {
                    force: true,
                    gov_cert: Some(gov_cert),
                } => {
                    gov_cert.verify(
                        eng_ver.quorum(),
                        &fed_id,
                        GovernanceActionKind::ForceRotateTree,
                        &GovernanceCert::payload_hash_force_rotate_tree(),
                        next_seq,
                    )?;
                    if eng_ver.is_gov_cert_used(&gov_cert.digest())? {
                        return Err(FedError::InvalidRequest(
                            "governance certificate already used".into(),
                        ));
                    }
                    Ok(())
                }
                BftAction::PruneTree { tree_id, gov_cert } => {
                    gov_cert.verify(
                        eng_ver.quorum(),
                        &fed_id,
                        GovernanceActionKind::PruneTree,
                        &GovernanceCert::payload_hash_prune_tree(*tree_id),
                        next_seq,
                    )?;
                    if eng_ver.is_gov_cert_used(&gov_cert.digest())? {
                        return Err(FedError::InvalidRequest(
                            "governance certificate already used".into(),
                        ));
                    }
                    Ok(())
                }
                _ => Err(FedError::PolicyViolation(
                    "internal leader-only or unauthorized action rejected on /internal/v1/bft/forward"
                        .into(),
                )),
            }
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        self.record_peer_replay_nonce(req.from_guardian_id, req.timestamp_unix, req.nonce)
            .await?;

        // H5: Do NOT unconditionally block on `sync_from_peers()` on every forwarded write!
        // Only sync lazily if the incoming `view_change_msgs` prove we are behind in `epoch_seq`
        // (or if `execute_action_inner` later hits a `Quorum` mismatch).
        if req.min_view > 0 && !req.view_change_msgs.is_empty() {
            let eng = Arc::clone(&self.engine);
            if let Ok(Ok(replica)) =
                tokio::task::spawn_blocking(move || eng.bft_replica_state()).await
            {
                let mut next_seq = replica.current_epoch_seq + 1;
                let max_vc_seq = req
                    .view_change_msgs
                    .iter()
                    .map(|m| m.epoch_seq)
                    .max()
                    .unwrap_or(0);
                if max_vc_seq > next_seq {
                    let _ = self.sync_from_peers().await;
                    let eng2 = Arc::clone(&self.engine);
                    if let Ok(Ok(rep2)) =
                        tokio::task::spawn_blocking(move || eng2.bft_replica_state()).await
                    {
                        next_seq = rep2.current_epoch_seq + 1;
                    }
                }
                let (cur_view, _) = self.effective_view(next_seq, replica.current_view).await;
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
            let eng = Arc::clone(&self.engine);
            let replica = tokio::task::spawn_blocking(move || eng.bft_replica_state())
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
            let next_seq = replica.current_epoch_seq + 1;
            let (view, high_qc) = self.effective_view(next_seq, replica.current_view).await;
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
                        return Ok(outcome);
                    }
                    ForwardResult::RemoteRejected(err) => {
                        return Err(err);
                    }
                    ForwardResult::LeaderUnavailable(reason) => {
                        // H5: Record leader stall so censoring leaders answering 200 OK on
                        // `/clock-sample` cannot veto view-change!
                        self.record_leader_stall(next_seq, view).await;
                        last_err = Some(FedError::Quorum(format!(
                            "leader guardian {leader} unreachable at (seq={next_seq}, view={view}): {reason}"
                        )));
                        let synced = self.sync_from_peers().await.unwrap_or(0);
                        if synced > 0 {
                            // Check if our action already committed during sync!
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

                // Re-check cache & replica state under `commit_lock`!
                if let Some(cached) = self.lookup_cached_action_outcome(&action).await? {
                    return Ok(cached);
                }

                let eng_re = Arc::clone(&self.engine);
                let cur_replica = tokio::task::spawn_blocking(move || eng_re.bft_replica_state())
                    .await
                    .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
                let cur_next_seq = cur_replica.current_epoch_seq + 1;
                let (cur_view, cur_high_qc) = self
                    .effective_view(cur_next_seq, cur_replica.current_view)
                    .await;
                if self.engine.expected_leader(cur_next_seq, cur_view) != local_id {
                    // Epoch advanced while waiting for `commit_lock`; loop to route cleanly.
                    continue;
                }

                // C2: If the view-change quorum carried a locked `VerifiedHighQc` with a proposal,
                // re-propose that locked action FIRST before proposing a fresh client action!
                let effective_high_qc = cur_high_qc.or(high_qc);
                if let Some(ref hqc) = effective_high_qc {
                    if let Some(ref locked_prop) = hqc.proposal {
                        let locked_res = self
                            .propose_and_commit_as_leader(
                                cur_view,
                                locked_prop.action.clone(),
                                Some(hqc.prepare_qc.clone()),
                            )
                            .await;
                        match locked_res {
                            Ok(locked_outcome) => {
                                // If the locked action WAS our own action, return it; otherwise loop
                                // so our client action proposes cleanly at `cur_next_seq + 1`!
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
                    let synced = self.sync_from_peers().await.unwrap_or(0);
                    if synced == 0 {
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

    /// Execute an internal leader-only [`BftAction`] (e.g. `ConfirmDeposit`, `ProposeMeltBatch`,
    /// `MarkMeltBroadcast`, `ConfirmMeltBatch`, `ProposeAntiZombieSweep`, `RefundMeltBatch`,
    /// `AdvanceClock`) directly when this guardian is the expected leader; returns `Ok(None)`
    /// cleanly if another guardian is the expected leader (never forwards internal actions over
    /// `POST /internal/v1/bft/forward`, C3!).
    async fn execute_leader_only_action(
        &self,
        action: BftAction,
    ) -> FedResult<Option<BftActionOutcome>> {
        let local_id = self.local_guardian_id()?;
        let _serial_guard = self.commit_lock.lock().await;
        let eng = Arc::clone(&self.engine);
        let replica = tokio::task::spawn_blocking(move || eng.bft_replica_state())
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
        let next_seq = replica.current_epoch_seq + 1;
        let (cur_view, high_qc) = self.effective_view(next_seq, replica.current_view).await;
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
                if locked_prop.action == action {
                    return Ok(Some(locked_outcome));
                }
                return Ok(None);
            }
        }
        let outcome = self
            .propose_and_commit_as_leader(cur_view, action, high_qc.map(|h| h.prepare_qc))
            .await?;
        Ok(Some(outcome))
    }

    async fn refresh_leader_action(&self, action: &BftAction) -> FedResult<BftAction> {
        match action {
            BftAction::CreateMintQuote { amount_grains, .. } => {
                let amt = *amount_grains;
                let eng = Arc::clone(&self.engine);
                tokio::task::spawn_blocking(move || {
                    eng.build_create_mint_quote_action(&MintQuoteRequest { amount_grains: amt })
                })
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))?
            }
            BftAction::CreateMeltQuote { req, .. } => {
                let req_clone = req.clone();
                let eng = Arc::clone(&self.engine);
                tokio::task::spawn_blocking(move || eng.build_create_melt_quote_action(req_clone))
                    .await
                    .map_err(|e| FedError::Storage(format!("join error: {e}")))?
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
        let eng = Arc::clone(&self.engine);
        let action_clone = action.clone();
        let vc_clone = view_change_msgs.to_vec();
        let req = match tokio::task::spawn_blocking(move || {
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
            Ok::<_, FedError>(req)
        })
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return ForwardResult::RemoteRejected(e),
            Err(e) => {
                return ForwardResult::RemoteRejected(FedError::Storage(format!("join error: {e}")))
            }
        };

        let endpoint = format!("{leader_url}/internal/v1/bft/forward");
        let resp = match self
            .http
            .post(endpoint)
            .timeout(self.forward_timeout)
            .json(&req)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => return ForwardResult::LeaderUnavailable(e.to_string()),
        };

        let status = resp.status();
        if status.is_success() {
            match read_bounded_json::<BftActionOutcome>(resp, DEFAULT_PEER_MAX_BODY_BYTES).await {
                Ok(outcome) => ForwardResult::Outcome(outcome),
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

    /// Drive a full 3-Phase Byzantine-Safe BFT round as the expected leader for `(next_seq, view)` (C1):
    /// 1. `build_proposal_with_high_qc` + local `handle_prepare` BEFORE broadcasting (M1B!)
    /// 2. Phase 1 (`Prepare`): parallel remote `Prepare` -> break immediately at `>= M` valid votes -> `PrepareQc`
    /// 3. Phase 2 (`PreCommit`): local `handle_pre_commit` + parallel remote `PreCommit` -> followers durably lock
    ///    `PrepareQc` in `redb` -> break immediately at `>= M` valid `PreCommitVote`s -> `PreCommitQc`
    /// 4. Phase 3 (`Commit`): local `handle_commit` + parallel remote `Commit` carrying `PreCommitQc` -> break at
    ///    `>= M` valid `CommitVote`s (with H5 retry loop if needed) -> `CommitQc`
    /// 5. Phase 4 (`FinalizeCommitQc`): local `handle_finalize_commit_qc` + authenticated `commit-qc` fan-out (M1C),
    ///    reloading full `>= M` `guardian_sigs` onto `MintQuote` outcomes (C7).
    async fn propose_and_commit_as_leader(
        &self,
        view: u64,
        action: BftAction,
        high_qc: Option<PrepareQc>,
    ) -> FedResult<BftActionOutcome> {
        let local_id = self.local_guardian_id()?;
        let threshold = self.engine.quorum().threshold as usize;
        let fed_id = self.engine.federation_id();
        let sub_timeout = self.sub_rpc_timeout;

        // 1. Build leader proposal with exact timestamp matching `validate_proposal_timestamp`.
        let eng = Arc::clone(&self.engine);
        let action_for_prop = action.clone();
        let proposal = tokio::task::spawn_blocking(move || {
            let proposal_ts = match &action_for_prop {
                BftAction::AdvanceClock {
                    epoch_timestamp, ..
                } => *epoch_timestamp,
                _ => eng.info()?.epoch_timestamp,
            };
            eng.build_proposal_with_high_qc(view, proposal_ts, action_for_prop, high_qc)
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let epoch_seq = proposal.epoch_seq;
        let (action_digest, prop_hash) = proposal.digests();

        // 2. Phase 1: Prepare — M1B: finish local proposal validation BEFORE broadcasting to peers!
        let eng_prep = Arc::clone(&self.engine);
        let prop_local = proposal.clone();
        let local_prep = tokio::task::spawn_blocking(move || eng_prep.handle_prepare(&prop_local))
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let mut prepare_votes: Vec<PrepareVote> = Vec::with_capacity(threshold);
        let mut seen_prep_voters: BTreeSet<u8> = BTreeSet::new();
        if local_prep.proposal_hash == prop_hash && local_prep.action_digest == action_digest {
            seen_prep_voters.insert(local_prep.voter_id);
            prepare_votes.push(local_prep);
        }

        let peers = self.remote_peers(local_id);
        let mut prep_set = JoinSet::new();
        for (_gid, url) in &peers {
            let client = self.http.clone();
            let prop_clone = proposal.clone();
            let endpoint = format!("{url}/internal/v1/bft/prepare");
            prep_set.spawn(async move {
                let resp = client
                    .post(endpoint)
                    .timeout(sub_timeout)
                    .json(&prop_clone)
                    .send()
                    .await
                    .ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                read_bounded_json::<PrepareVote>(resp, DEFAULT_PEER_MAX_BODY_BYTES)
                    .await
                    .ok()
            });
        }

        while prepare_votes.len() < threshold {
            let Some(res) = prep_set.join_next().await else {
                break;
            };
            if let Ok(Some(vote)) = res {
                if vote.federation_id == fed_id
                    && vote.epoch_seq == epoch_seq
                    && vote.view == view
                    && vote.proposal_hash == prop_hash
                    && vote.action_digest == action_digest
                    && !seen_prep_voters.contains(&vote.voter_id)
                {
                    let eng_v = Arc::clone(&self.engine);
                    let v_clone = vote.clone();
                    let ok =
                        tokio::task::spawn_blocking(move || v_clone.verify(eng_v.quorum()).is_ok())
                            .await
                            .unwrap_or(false);
                    if ok {
                        seen_prep_voters.insert(vote.voter_id);
                        prepare_votes.push(vote);
                    }
                }
            }
        }
        prep_set.abort_all();

        if prepare_votes.len() < threshold {
            return Err(FedError::Quorum(format!(
                "Phase-1 Prepare failed for (epoch_seq={epoch_seq}, view={view}): got {} valid votes, need >= {threshold}",
                prepare_votes.len()
            )));
        }

        let prepare_qc = PrepareQc {
            federation_id: fed_id,
            epoch_seq,
            view,
            proposal_hash: prop_hash,
            action_digest,
            votes: prepare_votes,
        };

        // 3. Phase 2 (C1): Mandatory PreCommit follower-lock round (`PrepareQc` -> `PreCommitQc`)!
        // Durably locks `PrepareQc` on local leader + `>= M - 1` remote followers BEFORE any replica
        // enters Phase-3 Commit!
        let eng_pc = Arc::clone(&self.engine);
        let prop_pc = proposal.clone();
        let pqc_pc = prepare_qc.clone();
        let local_pc =
            tokio::task::spawn_blocking(move || eng_pc.handle_pre_commit(&prop_pc, &pqc_pc))
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let mut pre_commit_votes: Vec<PreCommitVote> = Vec::with_capacity(threshold);
        let mut seen_pc_voters: BTreeSet<u8> = BTreeSet::new();
        if local_pc.proposal_hash == prop_hash && local_pc.action_digest == action_digest {
            seen_pc_voters.insert(local_pc.voter_id);
            pre_commit_votes.push(local_pc);
        }

        let pc_req_compact = PreCommitRequest {
            proposal: None,
            prepare_qc: prepare_qc.clone(),
        };
        let pc_req_full = PreCommitRequest {
            proposal: Some(proposal.clone()),
            prepare_qc: prepare_qc.clone(),
        };
        let mut pc_set = JoinSet::new();
        for (gid, url) in &peers {
            let client = self.http.clone();
            let peer_already_has_proposal = seen_prep_voters.contains(gid);
            let req_first = if peer_already_has_proposal {
                pc_req_compact.clone()
            } else {
                pc_req_full.clone()
            };
            let req_fallback = pc_req_full.clone();
            let endpoint = format!("{url}/internal/v1/bft/pre-commit");
            pc_set.spawn(async move {
                let mut resp = client
                    .post(&endpoint)
                    .timeout(sub_timeout)
                    .json(&req_first)
                    .send()
                    .await
                    .ok()?;
                if peer_already_has_proposal && resp.status() == reqwest::StatusCode::NOT_FOUND {
                    // Follower evicted its in-memory proposal cache; transparently resend full proposal.
                    resp = client
                        .post(&endpoint)
                        .timeout(sub_timeout)
                        .json(&req_fallback)
                        .send()
                        .await
                        .ok()?;
                }
                if !resp.status().is_success() {
                    return None;
                }
                read_bounded_json::<PreCommitVote>(resp, DEFAULT_PEER_MAX_BODY_BYTES)
                    .await
                    .ok()
            });
        }

        while pre_commit_votes.len() < threshold {
            let Some(res) = pc_set.join_next().await else {
                break;
            };
            if let Ok(Some(vote)) = res {
                if vote.federation_id == fed_id
                    && vote.epoch_seq == epoch_seq
                    && vote.view == view
                    && vote.proposal_hash == prop_hash
                    && vote.action_digest == action_digest
                    && !seen_pc_voters.contains(&vote.voter_id)
                {
                    let eng_v = Arc::clone(&self.engine);
                    let v_clone = vote.clone();
                    let ok =
                        tokio::task::spawn_blocking(move || v_clone.verify(eng_v.quorum()).is_ok())
                            .await
                            .unwrap_or(false);
                    if ok {
                        seen_pc_voters.insert(vote.voter_id);
                        pre_commit_votes.push(vote);
                    }
                }
            }
        }
        pc_set.abort_all();

        if pre_commit_votes.len() < threshold {
            return Err(FedError::Quorum(format!(
                "Phase-2 PreCommit failed for (epoch_seq={epoch_seq}, view={view}): got {} valid votes, need >= {threshold}",
                pre_commit_votes.len()
            )));
        }

        let pre_commit_qc = PreCommitQc {
            federation_id: fed_id,
            epoch_seq,
            view,
            proposal_hash: prop_hash,
            action_digest,
            votes: pre_commit_votes,
        };

        // 4. Phase 3: Commit carrying verified `PreCommitQc` (local + parallel remote peers;
        // M4 early quorum break + H5 retry without double-proposing!).
        let eng_commit = Arc::clone(&self.engine);
        let prop_c = proposal.clone();
        let pqc_c = prepare_qc.clone();
        let pcqc_c = pre_commit_qc.clone();
        let local_commit_handle =
            tokio::task::spawn_blocking(move || eng_commit.handle_commit(&prop_c, &pqc_c, &pcqc_c));

        let commit_req_compact = CommitRequest {
            proposal: None,
            prepare_qc: prepare_qc.clone(),
            pre_commit_qc: pre_commit_qc.clone(),
        };
        let commit_req_full = CommitRequest {
            proposal: Some(proposal.clone()),
            prepare_qc: prepare_qc.clone(),
            pre_commit_qc: pre_commit_qc.clone(),
        };

        let mut commit_votes: Vec<CommitVote> = Vec::with_capacity(threshold);
        let mut seen_commit_voters: BTreeSet<u8> = BTreeSet::new();

        // Fan out first Phase-3 round concurrently with local commit, omitting the 60 KB STARK
        // proposal body for peers that already voted in Phase 1 or Phase 2 (with automatic 404
        // fallback to the full proposal if a peer restarted or evicted its cache).
        let mut commit_set = JoinSet::new();
        for (gid, url) in &peers {
            let client = self.http.clone();
            let peer_already_has_proposal =
                seen_prep_voters.contains(gid) || seen_pc_voters.contains(gid);
            let req_first = if peer_already_has_proposal {
                commit_req_compact.clone()
            } else {
                commit_req_full.clone()
            };
            let req_fallback = commit_req_full.clone();
            let endpoint = format!("{url}/internal/v1/bft/commit");
            let peer_gid = *gid;
            commit_set.spawn(async move {
                let mut resp = client
                    .post(&endpoint)
                    .timeout(sub_timeout)
                    .json(&req_first)
                    .send()
                    .await
                    .ok()?;
                if peer_already_has_proposal && resp.status() == reqwest::StatusCode::NOT_FOUND {
                    resp = client
                        .post(&endpoint)
                        .timeout(sub_timeout)
                        .json(&req_fallback)
                        .send()
                        .await
                        .ok()?;
                }
                if !resp.status().is_success() {
                    return None;
                }
                let cv = read_bounded_json::<CommitVote>(resp, DEFAULT_PEER_MAX_BODY_BYTES)
                    .await
                    .ok()?;
                Some((peer_gid, cv))
            });
        }

        let (local_cv, mut outcome) = local_commit_handle
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let result_epoch_id = local_cv.result_epoch_id;
        let result_tree_id = local_cv.result_tree_id;
        let result_leaf_count = local_cv.result_leaf_count;
        let result_anchor_root = local_cv.result_anchor_root;
        let result_epoch_ts = local_cv.epoch_timestamp;

        seen_commit_voters.insert(local_cv.voter_id);
        commit_votes.push(local_cv);

        for retry in 0..=MAX_PHASE2_COMMIT_RETRIES {
            while commit_votes.len() < threshold {
                let Some(res) = commit_set.join_next().await else {
                    break;
                };
                if let Ok(Some((_peer_gid, cv))) = res {
                    if cv.federation_id == fed_id
                        && cv.epoch_seq == epoch_seq
                        && cv.view == view
                        && cv.proposal_hash == prop_hash
                        && cv.result_epoch_id == result_epoch_id
                        && cv.result_tree_id == result_tree_id
                        && cv.result_leaf_count == result_leaf_count
                        && cv.result_anchor_root == result_anchor_root
                        && cv.epoch_timestamp == result_epoch_ts
                        && !seen_commit_voters.contains(&cv.voter_id)
                    {
                        // M1: Verify remote CommitVote ONCE on blocking pool.
                        let eng_v = Arc::clone(&self.engine);
                        let cv_c = cv.clone();
                        let ok = tokio::task::spawn_blocking(move || {
                            cv_c.verify(eng_v.quorum()).is_ok()
                        })
                        .await
                        .unwrap_or(false);
                        if ok {
                            seen_commit_voters.insert(cv.voter_id);
                            commit_votes.push(cv);
                        }
                    }
                }
            }
            commit_set.abort_all();

            if commit_votes.len() >= threshold {
                break;
            }
            if retry == MAX_PHASE2_COMMIT_RETRIES {
                break;
            }
            // H5: Local replica already committed `epoch_seq` under a valid `PreCommitQc` — retry
            // remaining peers rather than view-changing and double-proposing!
            tokio::time::sleep(Duration::from_millis(50 * (retry as u64 + 1))).await;
            for (gid, url) in &peers {
                if seen_commit_voters.contains(gid) {
                    continue;
                }
                let client = self.http.clone();
                let req_clone = commit_req_full.clone();
                let endpoint = format!("{url}/internal/v1/bft/commit");
                let peer_gid = *gid;
                commit_set.spawn(async move {
                    let resp = client
                        .post(endpoint)
                        .timeout(sub_timeout)
                        .json(&req_clone)
                        .send()
                        .await
                        .ok()?;
                    if !resp.status().is_success() {
                        return None;
                    }
                    let cv = read_bounded_json::<CommitVote>(resp, DEFAULT_PEER_MAX_BODY_BYTES)
                        .await
                        .ok()?;
                    Some((peer_gid, cv))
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

        // 5. Phase 4: Finalize CommitQc locally first.
        let eng_fin = Arc::clone(&self.engine);
        let cqc_local = commit_qc.clone();
        tokio::task::spawn_blocking(move || {
            eng_fin.handle_finalize_commit_qc(epoch_seq, &cqc_local)
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        // C7: For `CreateMintQuote`, reload the finalized `MintQuote` from storage so
        // `POST /v1/mint/quote/xsl` immediately returns all `>= M` verified ML-DSA-65 `guardian_sigs`!
        if let BftActionOutcome::MintQuote(ref mut pub_q) = outcome {
            let eng_q = Arc::clone(&self.engine);
            let qid = pub_q.quote_id.clone();
            if let Ok(Ok(refreshed)) =
                tokio::task::spawn_blocking(move || eng_q.get_mint_quote(&qid)).await
            {
                *pub_q = refreshed;
            }
        }

        // M1C + M4: Broadcast peer-authenticated `commit-qc` to remote peers; wait briefly up to
        // `FINALIZE_FANOUT_GRACE` (breaking early once `>= threshold - 1` online peers ack).
        let fin_req = FinalizeCommitQcRequest {
            federation_id: fed_id,
            epoch_seq,
            commit_qc,
        };
        let commit_qc_path = "/internal/v1/bft/commit-qc";
        let mut fin_handles = Vec::with_capacity(peers.len());
        let (ack_tx, mut ack_rx) = tokio::sync::mpsc::channel::<()>(peers.len().max(1));
        for (_gid, url) in &peers {
            let Ok(headers) = self.build_peer_auth_headers(commit_qc_path).await else {
                continue;
            };
            let client = self.http.clone();
            let req_clone = fin_req.clone();
            let endpoint = format!("{url}{commit_qc_path}");
            let tx = ack_tx.clone();
            fin_handles.push(tokio::spawn(async move {
                if let Ok(resp) = client
                    .post(endpoint)
                    .timeout(sub_timeout)
                    .headers(headers)
                    .json(&req_clone)
                    .send()
                    .await
                {
                    if resp.status().is_success() {
                        let _ = tx.send(()).await;
                    }
                }
            }));
        }
        drop(ack_tx);
        // Wait briefly (up to `FINALIZE_FANOUT_GRACE = 250ms`) for all online peers to persist the
        // finalized `CommitQc` so immediately-following reads see full `>= M` attestations everywhere,
        // while still detaching offline/blackholed peers after 250ms.
        let target_acks = peers.len();
        let _ = tokio::time::timeout(FINALIZE_FANOUT_GRACE, async {
            let mut acked = 0usize;
            while acked < target_acks && ack_rx.recv().await.is_some() {
                acked += 1;
            }
        })
        .await;
        // Remaining background tasks finish asynchronously without blocking the client response.
        let _ = fin_handles;

        // Reset local view state & record progress for the next epoch.
        {
            let mut vs = self.view_state.lock().await;
            vs.epoch_seq = epoch_seq + 1;
            vs.view = 0;
            vs.high_qc = None;
        }
        self.note_epoch_progress(epoch_seq).await;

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
            let eng = Arc::clone(&self.engine);
            let local_seq = tokio::task::spawn_blocking(move || eng.bft_replica_state())
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))??
                .current_epoch_seq;
            let from_seq = local_seq + 1;
            let path_and_query =
                format!("/internal/v1/bft/log?from_seq={from_seq}&limit={DEFAULT_LOG_SYNC_BATCH}");

            let mut fetch_set = JoinSet::new();
            for (_gid, url) in &peers {
                let Ok(headers) = self.build_peer_auth_headers(&path_and_query).await else {
                    continue;
                };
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
                            min_peer_earliest_seq = Some(match min_peer_earliest_seq {
                                Some(cur) => cur.min(earliest),
                                None => earliest,
                            });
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
                        // Gap in peer's log -> stop this peer and try next candidate peer!
                        break;
                    }
                    let eng_rep = Arc::clone(&self.engine);
                    let res =
                        tokio::task::spawn_blocking(move || eng_rep.replay_committed_entry(&entry))
                            .await
                            .map_err(|e| FedError::Storage(format!("join error: {e}")))?;
                    match res {
                        Ok(()) => {
                            replayed_this_pass += 1;
                            total_replayed += 1;
                            current_tip += 1;
                        }
                        Err(_) => {
                            // Byzantine/forged entry from this peer -> fall back to next peer!
                            break;
                        }
                    }
                }
            }

            if replayed_this_pass == 0 {
                break;
            }
            self.note_epoch_progress(local_seq + replayed_this_pass as u64)
                .await;
        }

        Ok(total_replayed)
    }

    /// Decentralized fast-confirmation reorg consensus (H3, #1, #6):
    /// polls self + remote peers (`GET /internal/v1/bft/fast-reorg-observations`), enforces
    /// bounded response bodies & per-peer observation caps, deduplicates before ML-DSA
    /// verification, and proposes `BftAction::RecordFastConfReorg` whenever `>= M` distinct
    /// guardians independently confirm an already-issued fast-confirmed deposit tx was reorged!
    pub async fn tick_distributed_fast_reorgs(&self) -> FedResult<usize> {
        if !self.is_current_leader().await {
            return Ok(0);
        }
        let local_id = self.local_guardian_id()?;
        let fed_id = self.engine.federation_id();
        let threshold = self.engine.quorum().threshold as usize;
        let sub_timeout = self.sub_rpc_timeout;
        let max_obs_per_peer = self
            .engine
            .config()
            .max_active_unpaid_mint_quotes
            .max(64)
            .saturating_mul(2)
            .max(256);

        let eng_chk = Arc::clone(&self.engine);
        let has_fast =
            tokio::task::spawn_blocking(move || eng_chk.has_unabsorbed_fast_issued_quotes())
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
        if !has_fast {
            return Ok(0);
        }

        let eng_local = Arc::clone(&self.engine);
        let local_obs =
            tokio::task::spawn_blocking(move || eng_local.collect_local_fast_reorg_observations())
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let path_and_query = "/internal/v1/bft/fast-reorg-observations";
        let peers = self.remote_peers(local_id);
        let mut set = JoinSet::new();
        for (peer_gid, url) in &peers {
            let Ok(headers) = self.build_peer_auth_headers(path_and_query).await else {
                continue;
            };
            let client = self.http.clone();
            let endpoint = format!("{url}{path_and_query}");
            let expected_gid = *peer_gid;
            set.spawn(async move {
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
                let obs_list = read_bounded_json::<Vec<FastConfReorgObservation>>(
                    resp,
                    DEFAULT_PEER_MAX_BODY_BYTES,
                )
                .await
                .ok()?;
                if obs_list.len() > max_obs_per_peer {
                    return None;
                }
                Some((expected_gid, obs_list))
            });
        }

        let mut deduped_obs: Vec<FastConfReorgObservation> = Vec::new();
        let mut seen_keys: BTreeSet<(u8, String, Hash32)> = BTreeSet::new();
        for obs in local_obs {
            if obs.guardian_id == local_id
                && seen_keys.insert((obs.guardian_id, obs.quote_id.clone(), obs.missing_l1_txid))
            {
                deduped_obs.push(obs);
            }
        }
        let _ = tokio::time::timeout(sub_timeout, async {
            while let Some(res) = set.join_next().await {
                if let Ok(Some((expected_gid, obs_list))) = res {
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
            }
        })
        .await;
        set.abort_all();

        if deduped_obs.is_empty() {
            return Ok(0);
        }

        let eng_flt = Arc::clone(&self.engine);
        let grouped = tokio::task::spawn_blocking(move || {
            let mut grouped: BTreeMap<String, BTreeMap<u8, FastConfReorgObservation>> =
                BTreeMap::new();
            for obs in deduped_obs {
                if obs.federation_id != fed_id {
                    continue;
                }
                let bucket = grouped.entry(obs.quote_id.clone()).or_default();
                if !bucket.contains_key(&obs.guardian_id) && obs.verify(eng_flt.quorum()).is_ok() {
                    bucket.insert(obs.guardian_id, obs);
                }
            }
            grouped
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))?;

        let mut recorded = 0usize;
        for (quote_id, by_guardian) in grouped {
            if by_guardian.len() < threshold {
                continue;
            }
            let observations: Vec<FastConfReorgObservation> = by_guardian.into_values().collect();
            let action = BftAction::RecordFastConfReorg {
                quote_id,
                observations,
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
    /// fast_mint_max_grains / expiry / paused enforcement + H5 short sub-RPC timeout):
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
        let max_obs_per_peer = self
            .engine
            .config()
            .max_active_unpaid_mint_quotes
            .max(64)
            .saturating_mul(2)
            .max(256);

        let eng = Arc::clone(&self.engine);
        let ((cold_bal, hot_bal), local_obs, now_ts, fast_confs_paused) =
            tokio::task::spawn_blocking(move || {
                let bals = eng.sync_vault_utxos_from_l1()?;
                let obs = eng.collect_local_deposit_observations_bounded(
                    DEFAULT_MAX_DEPOSIT_OBS_PER_POLL,
                    true,
                )?;
                let now_ts = eng.info()?.epoch_timestamp;
                let fast_paused = eng.is_fast_confirmations_paused()?;
                Ok::<_, FedError>((bals, obs, now_ts, fast_paused))
            })
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let path_and_query = "/internal/v1/bft/deposit-obs";
        let peers = self.remote_peers(local_id);
        let mut set = JoinSet::new();
        for (peer_gid, url) in &peers {
            let Ok(headers) = self.build_peer_auth_headers(path_and_query).await else {
                continue;
            };
            let client = self.http.clone();
            let endpoint = format!("{url}{path_and_query}");
            let expected_gid = *peer_gid;
            set.spawn(async move {
                let resp = match client
                    .get(&endpoint)
                    .timeout(obs_timeout)
                    .headers(headers)
                    .send()
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!(
                            "[scruple-mint] deposit-obs peer g{expected_gid} ({endpoint}) request failed: {e}"
                        );
                        return None;
                    }
                };
                if !resp.status().is_success() {
                    eprintln!(
                        "[scruple-mint] deposit-obs peer g{expected_gid} returned HTTP {}",
                        resp.status()
                    );
                    return None;
                }
                let obs_list = match read_bounded_json::<Vec<DepositObservation>>(
                    resp,
                    DEFAULT_PEER_MAX_BODY_BYTES,
                )
                .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!(
                            "[scruple-mint] deposit-obs peer g{expected_gid} decode error: {e}"
                        );
                        return None;
                    }
                };
                if obs_list.len() > max_obs_per_peer {
                    eprintln!(
                        "[scruple-mint] deposit-obs peer g{expected_gid} returned {} observations > cap {max_obs_per_peer}",
                        obs_list.len()
                    );
                    return None;
                }
                Some((expected_gid, obs_list))
            });
        }

        // #6: Deduplicate `(guardian_id, quote_id, l1_txid)` BEFORE running ML-DSA verification
        // and require each peer's observations to match `expected_gid` so a Byzantine peer cannot
        // shadow honest peers or burn CPU with duplicate invalid observations.
        let mut raw_obs: Vec<DepositObservation> = Vec::new();
        let mut seen_obs_keys: BTreeSet<(u8, String, Hash32)> = BTreeSet::new();
        for obs in local_obs {
            if obs.guardian_id == local_id
                && seen_obs_keys.insert((obs.guardian_id, obs.quote_id.clone(), obs.l1_txid))
            {
                raw_obs.push(obs);
            }
        }
        let mut responded_peers = 0usize;
        if tokio::time::timeout(obs_timeout, async {
            while let Some(res) = set.join_next().await {
                if let Ok(Some((expected_gid, obs_list))) = res {
                    responded_peers += 1;
                    for obs in obs_list {
                        if obs.guardian_id == expected_gid
                            && seen_obs_keys.insert((
                                obs.guardian_id,
                                obs.quote_id.clone(),
                                obs.l1_txid,
                            ))
                        {
                            raw_obs.push(obs);
                        }
                    }
                }
            }
        })
        .await
        .is_err()
        {
            eprintln!(
                "[scruple-mint] deposit-obs peer fan-out timed out after {:?} ({responded_peers}/{} peers responded)",
                obs_timeout,
                peers.len()
            );
        }
        set.abort_all();

        // H3 + M1 + #4: Filter by quote's required confirmations (enforcing std_confs whenever
        // expired, `now_ts > expiry_unix`, Paid/Issued additional deposit, fast confs paused, or
        // `confirmed_grains > fast_mint_max_grains`) & verify ML-DSA-65 sigs off-runtime.
        type DepositGroupKey = (String, Hash32, u64, Vec<(Hash32, u32)>);
        let eng_flt = Arc::clone(&self.engine);
        let grouped = tokio::task::spawn_blocking(move || {
            let mut quote_cache: BTreeMap<String, Option<MintQuote>> = BTreeMap::new();
            let mut grouped: BTreeMap<DepositGroupKey, BTreeMap<u8, DepositObservation>> =
                BTreeMap::new();
            for obs in raw_obs {
                if obs.federation_id != fed_id || obs.credited_outpoints.is_empty() {
                    continue;
                }
                let quote_opt = quote_cache.entry(obs.quote_id.clone()).or_insert_with(|| {
                    match eng_flt.get_mint_quote(&obs.quote_id) {
                        Ok(q) if q.state != MintQuoteState::DoubleSpendDetected => Some(q),
                        _ => None,
                    }
                });
                let Some(q) = quote_opt.as_ref() else {
                    continue;
                };
                // H3: Enforce standard_confirmations when quote is expired (or past expiry_unix),
                // already Paid/Issued (additional deposit), fast confirmations are paused, OR
                // actual observed deposit exceeds fast_mint_max_grains!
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
                // H3: Strictly discard Byzantine/premature observations with `confirmations < needed`!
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
                if !bucket.contains_key(&obs.guardian_id) && obs.verify(eng_flt.quorum()).is_ok() {
                    bucket.insert(obs.guardian_id, obs);
                }
            }
            grouped
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))?;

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
        // SQIsign Level-1 signing + verification can take a few hundred ms; keep bounded.
        let sig_timeout = self.sub_rpc_timeout.max(Duration::from_secs(4));

        let mut partials: Vec<MeltPartialSig> = Vec::with_capacity(threshold);
        let mut seen: BTreeSet<u8> = BTreeSet::new();

        // Local partial SQIsign signature.
        let eng_sig = Arc::clone(&self.engine);
        let bid_local = batch_id.to_string();
        if let Ok(Ok(local_ps)) = tokio::task::spawn_blocking(move || {
            if is_anti_zombie {
                eng_sig.sign_local_anti_zombie_sweep(&bid_local)
            } else {
                eng_sig.sign_local_melt_batch(&bid_local)
            }
        })
        .await
        {
            seen.insert(local_ps.guardian_id);
            partials.push(local_ps);
        }

        let peers = self.remote_peers(local_id);
        let mut set = JoinSet::new();
        for (_gid, url) in &peers {
            let eng_s = Arc::clone(&self.engine);
            let bid_s = batch_id.to_string();
            let Ok(Ok(sig_req)) = tokio::task::spawn_blocking(move || {
                let mut req = MeltSigRequest {
                    federation_id: fed_id,
                    from_guardian_id: local_id,
                    timestamp_unix: unix_now_secs(),
                    nonce: random_nonce16(),
                    batch_id: bid_s,
                    is_anti_zombie,
                    sig: Vec::new(),
                };
                req.sig = eng_s.quorum().sign_local_digest(&req.digest())?.signature;
                Ok::<_, FedError>(req)
            })
            .await
            else {
                continue;
            };
            let client = self.http.clone();
            let endpoint = format!("{url}/internal/v1/bft/melt-sig");
            set.spawn(async move {
                let resp = client
                    .post(endpoint)
                    .timeout(sig_timeout)
                    .json(&sig_req)
                    .send()
                    .await
                    .ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                read_bounded_json::<MeltPartialSig>(resp, DEFAULT_PEER_MAX_BODY_BYTES)
                    .await
                    .ok()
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
                    let eng_v = Arc::clone(&self.engine);
                    let bid_v = batch_id.to_string();
                    let ps_c = ps.clone();
                    // H4: Verify BOTH outer ML-DSA-65 AND inner SQIsign signature(s) against the
                    // batch sighash & expected Hot pubkey BEFORE inserting / calling `abort_all()`!
                    let ok = tokio::task::spawn_blocking(move || {
                        eng_v
                            .verify_partial_sig(&bid_v, &ps_c, is_anti_zombie)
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

        let eng = Arc::clone(&self.engine);
        let txids_local = txids.to_vec();
        let local_obs =
            tokio::task::spawn_blocking(move || eng.collect_local_tx_observations(&txids_local))
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let peers = self.remote_peers(local_id);
        let mut set = JoinSet::new();
        for (_gid, url) in &peers {
            let eng_s = Arc::clone(&self.engine);
            let txids_s = txids.to_vec();
            let Ok(Ok(tx_req)) = tokio::task::spawn_blocking(move || {
                let mut req = TxObsRequest {
                    federation_id: fed_id,
                    from_guardian_id: local_id,
                    timestamp_unix: unix_now_secs(),
                    nonce: random_nonce16(),
                    txids: txids_s,
                    sig: Vec::new(),
                };
                req.sig = eng_s.quorum().sign_local_digest(&req.digest())?.signature;
                Ok::<_, FedError>(req)
            })
            .await
            else {
                continue;
            };
            let client = self.http.clone();
            let endpoint = format!("{url}/internal/v1/bft/tx-obs");
            let max_tx_obs = txids.len().max(1);
            set.spawn(async move {
                let resp = client
                    .post(endpoint)
                    .timeout(sub_timeout)
                    .json(&tx_req)
                    .send()
                    .await
                    .ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                let list = read_bounded_json::<Vec<TxConfirmObservation>>(
                    resp,
                    DEFAULT_PEER_MAX_BODY_BYTES,
                )
                .await
                .ok()?;
                if list.len() > max_tx_obs {
                    return None;
                }
                Some(list)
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

    /// Collect confirmed `TxConfirmObservation`s (`>= std_confs`) across self + peers.
    async fn collect_tx_confirm_observations(
        &self,
        txids: &[Hash32],
    ) -> FedResult<BTreeMap<Hash32, BTreeMap<u8, TxConfirmObservation>>> {
        let fed_id = self.engine.federation_id();
        let std_confs = self.engine.config().l1_policy.standard_confirmations;
        let all_obs = self.fetch_raw_tx_observations(txids).await?;

        // M1: Verify all ML-DSA-65 observation signatures on blocking pool.
        let eng_v = Arc::clone(&self.engine);
        tokio::task::spawn_blocking(move || {
            let mut obs_by_txid: BTreeMap<Hash32, BTreeMap<u8, TxConfirmObservation>> =
                BTreeMap::new();
            for obs in all_obs {
                if obs.federation_id == fed_id && obs.confirmed && obs.confirmations >= std_confs {
                    let bucket = obs_by_txid.entry(obs.l1_txid).or_default();
                    if !bucket.contains_key(&obs.guardian_id) && obs.verify(eng_v.quorum()).is_ok()
                    {
                        bucket.insert(obs.guardian_id, obs);
                    }
                }
            }
            obs_by_txid
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))
    }

    /// Collect unconfirmed `TxConfirmObservation`s (`!confirmed && confirmations == 0`) across
    /// self + peers for C3C anti-zombie timeout authorization.
    async fn collect_tx_unconfirmed_observations(
        &self,
        txids: &[Hash32],
    ) -> FedResult<BTreeMap<Hash32, BTreeMap<u8, TxConfirmObservation>>> {
        let fed_id = self.engine.federation_id();
        let all_obs = self.fetch_raw_tx_observations(txids).await?;

        let eng_v = Arc::clone(&self.engine);
        tokio::task::spawn_blocking(move || {
            let mut obs_by_txid: BTreeMap<Hash32, BTreeMap<u8, TxConfirmObservation>> =
                BTreeMap::new();
            for obs in all_obs {
                if obs.federation_id == fed_id && !obs.confirmed && obs.confirmations == 0 {
                    let bucket = obs_by_txid.entry(obs.l1_txid).or_default();
                    if !bucket.contains_key(&obs.guardian_id) && obs.verify(eng_v.quorum()).is_ok()
                    {
                        bucket.insert(obs.guardian_id, obs);
                    }
                }
            }
            obs_by_txid
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))
    }

    /// Decentralized melt batching, WAL `get_tx` reconciliation, single-key SQIsign partial
    /// signature assembly, distributed anti-zombie timeout recovery, and quorum L1 confirmation
    /// (C3 + C4 per-batch error isolation & `Broadcasting` recovery + M2 `list_active_melt_batches`).
    pub async fn tick_distributed_melts(&self) -> FedResult<DistributedMeltReport> {
        let _ = self.sync_from_peers().await;
        let threshold = self.engine.quorum().threshold as usize;

        let eng_sync = Arc::clone(&self.engine);
        let _ = tokio::task::spawn_blocking(move || eng_sync.sync_vault_utxos_from_l1()).await;

        let mut report = DistributedMeltReport::default();

        // M2: O(active) query via `list_active_melt_batches()` instead of scanning `BFT_LOG_TABLE`!
        let eng_list = Arc::clone(&self.engine);
        let mut active: Vec<StoredMeltBatch> =
            tokio::task::spawn_blocking(move || eng_list.list_active_melt_batches())
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        // Phase A: Propose a new melt batch if no batch is currently `Broadcasting` and we are leader.
        let has_broadcasting = active
            .iter()
            .any(|b| b.state == MeltBatchState::Broadcasting);
        if !has_broadcasting && self.is_current_leader().await {
            let eng_prop = Arc::clone(&self.engine);
            let maybe_action =
                tokio::task::spawn_blocking(move || eng_prop.build_melt_batch_proposal_action())
                    .await
                    .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
            if let Some(action) = maybe_action {
                match self.execute_leader_only_action(action).await {
                    Ok(Some(BftActionOutcome::MeltBatchProposed { .. })) => {
                        report.batches_proposed += 1;
                    }
                    Ok(_) | Err(FedError::Conflict(_)) => {}
                    Err(e) => return Err(e),
                }
                let eng_re = Arc::clone(&self.engine);
                active = tokio::task::spawn_blocking(move || eng_re.list_active_melt_batches())
                    .await
                    .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
            }
        }

        // Phase B: Reconcile `Broadcasting` batches (C3 + C4: check `rpc.get_tx` BEFORE `submit_tx`,
        // and isolate `submit_tx` / assembly errors per-batch so Phase C/D are NEVER aborted!).
        report.batches_broadcast = self.reconcile_broadcasting_melt_batches(&active).await?;

        // Phase C: Distributed Anti-Zombie Timeout Recovery (C3C + C4):
        // Check timed-out `Broadcasting | Broadcast` batches (unconfirmed past `melt_timeout_secs`)
        // with `>= M` unconfirmed `TxConfirmObservation`s -> propose `ProposeAntiZombieSweep` ->
        // collect `>= M` partial SQIsign sweep sigs -> assemble & submit!
        let (now_ts, timeout_secs) = {
            let eng_t = Arc::clone(&self.engine);
            let timeout = eng_t.config().l1_policy.melt_timeout_secs;
            let now = tokio::task::spawn_blocking(move || eng_t.info().map(|i| i.epoch_timestamp))
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
            (now, timeout)
        };

        let eng_list2 = Arc::clone(&self.engine);
        let active2 = tokio::task::spawn_blocking(move || eng_list2.list_active_melt_batches())
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let timed_out_candidates: Vec<&StoredMeltBatch> = active2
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
                .collect_tx_unconfirmed_observations(&candidate_txids)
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

                let eng_az = Arc::clone(&self.engine);
                let bid_az = batch.batch_id.clone();
                let maybe_az = tokio::task::spawn_blocking(move || {
                    eng_az.build_anti_zombie_proposal_action(&bid_az, unconf_obs)
                })
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
                if let Some(az_action) = maybe_az {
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

        // For any `Invalidating` batch, ensure the anti-zombie sweep tx is partial-signed,
        // assembled, and broadcast on L1 (C3 + C4 per-batch error isolation).
        let eng_list3 = Arc::clone(&self.engine);
        let active3 = tokio::task::spawn_blocking(move || eng_list3.list_active_melt_batches())
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        for batch in active3
            .iter()
            .filter(|b| b.state == MeltBatchState::Invalidating)
        {
            let Some(inv_txid) = batch.invalidation_txid else {
                continue;
            };
            let eng_chk = Arc::clone(&self.engine);
            let already_submitted =
                match tokio::task::spawn_blocking(move || eng_chk.rpc().get_tx(&inv_txid)).await {
                    Ok(Ok(opt)) => opt.is_some(),
                    Ok(Err(e)) => {
                        eprintln!(
                            "[scruple-mint] anti-zombie get_tx error for {}: {e}",
                            batch.batch_id
                        );
                        continue;
                    }
                    Err(e) => {
                        eprintln!("[scruple-mint] anti-zombie join error: {e}");
                        continue;
                    }
                };
            if already_submitted {
                continue;
            }
            let partials = match self
                .collect_partial_sigs(&batch.batch_id, inv_txid, true)
                .await
            {
                Ok(p) => p,
                Err(e) => {
                    eprintln!(
                        "[scruple-mint] anti-zombie collect_partial_sigs error for {}: {e}",
                        batch.batch_id
                    );
                    continue;
                }
            };
            if partials.len() < threshold {
                continue;
            }
            let eng_asm = Arc::clone(&self.engine);
            let bid_asm = batch.batch_id.clone();
            let res = tokio::task::spawn_blocking(move || {
                let (txid, raw_tx) =
                    eng_asm.verify_and_assemble_anti_zombie_sweep(&bid_asm, &partials)?;
                if eng_asm.rpc().get_tx(&txid)?.is_none() {
                    let signed_tx = Transaction::from_bytes(&raw_tx)?;
                    let _ = eng_asm.rpc().submit_tx(&signed_tx, true)?;
                }
                Ok::<_, FedError>(txid)
            })
            .await;
            if let Ok(Err(e)) = res {
                eprintln!(
                    "[scruple-mint] anti-zombie submit_tx error for {}: {e}",
                    batch.batch_id
                );
            }
        }

        // Phase D: Confirm `Broadcasting | Broadcast | Invalidating` melt batches AND refund
        // confirmed `Invalidating` batches!
        let (confirmed, refunded) = self.reconcile_l1_melt_confirmations_and_refunds().await?;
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
        let eng_list = Arc::clone(&self.engine);
        let active = tokio::task::spawn_blocking(move || eng_list.list_active_melt_batches())
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
        self.reconcile_broadcasting_melt_batches(&active).await
    }

    async fn reconcile_broadcasting_melt_batches(
        &self,
        active: &[StoredMeltBatch],
    ) -> FedResult<usize> {
        let threshold = self.engine.quorum().threshold as usize;
        let mut broadcast_count = 0usize;
        for batch in active
            .iter()
            .filter(|b| b.state == MeltBatchState::Broadcasting)
        {
            if !self.is_current_leader().await {
                break;
            }
            let batch_id = batch.batch_id.clone();
            let expected_txid = batch.l1_txid;

            let eng_chk = Arc::clone(&self.engine);
            let already_on_l1 =
                match tokio::task::spawn_blocking(move || eng_chk.rpc().get_tx(&expected_txid))
                    .await
                {
                    Ok(Ok(opt)) => opt.is_some(),
                    Ok(Err(e)) => {
                        eprintln!(
                        "[scruple-mint] distributed melt Phase B get_tx error for {batch_id}: {e}"
                    );
                        continue;
                    }
                    Err(e) => {
                        eprintln!("[scruple-mint] distributed melt Phase B join error: {e}");
                        continue;
                    }
                };

            if !already_on_l1 {
                let partials = match self
                    .collect_partial_sigs(&batch_id, expected_txid, false)
                    .await
                {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!(
                            "[scruple-mint] distributed melt Phase B collect_partial_sigs error for {batch_id}: {e}"
                        );
                        continue;
                    }
                };
                if partials.len() < threshold {
                    continue;
                }
                let eng_asm = Arc::clone(&self.engine);
                let bid_asm = batch_id.clone();
                let submit_res = tokio::task::spawn_blocking(move || {
                    let (txid, raw_tx) =
                        eng_asm.verify_and_assemble_melt_batch(&bid_asm, &partials)?;
                    // Re-check `get_tx` right before `submit_tx` to handle concurrent submission.
                    if eng_asm.rpc().get_tx(&txid)?.is_none() {
                        let signed_tx = Transaction::from_bytes(&raw_tx)?;
                        let fast_fluff =
                            eng_asm.batch_has_immediate_melt(&bid_asm).unwrap_or(false);
                        let _ = eng_asm.rpc().submit_tx(&signed_tx, fast_fluff)?;
                    }
                    Ok::<_, FedError>(txid)
                })
                .await;
                match submit_res {
                    Ok(Ok(_txid)) => {}
                    Ok(Err(e)) => {
                        // C4: Log per-batch submit/assembly error and continue so Phase C/D still run!
                        eprintln!(
                            "[scruple-mint] distributed melt Phase B submit_tx error for {batch_id}: {e}"
                        );
                        continue;
                    }
                    Err(e) => {
                        eprintln!("[scruple-mint] distributed melt Phase B join error: {e}");
                        continue;
                    }
                }
            }

            match self
                .execute_leader_only_action(BftAction::MarkMeltBroadcast {
                    batch_id,
                    l1_txid: expected_txid,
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
        let (confirmed, _refunded) = self.reconcile_l1_melt_confirmations_and_refunds().await?;
        Ok(confirmed)
    }

    async fn reconcile_l1_melt_confirmations_and_refunds(&self) -> FedResult<(usize, usize)> {
        let _ = self.sync_from_peers().await;
        if !self.is_current_leader().await {
            return Ok((0, 0));
        }
        let threshold = self.engine.quorum().threshold as usize;
        let std_confs = self.engine.config().l1_policy.standard_confirmations;

        let eng_list = Arc::clone(&self.engine);
        let active = tokio::task::spawn_blocking(move || eng_list.list_active_melt_batches())
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        // C3C: Poll original `l1_txid` for ALL `Broadcasting | Broadcast | Invalidating` batches so
        // if the original melt transaction wins the L1 confirmation race, it still confirms cleanly!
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

        let mut txid_set: BTreeSet<Hash32> = BTreeSet::new();
        for (_, txid) in &original_melt_batches {
            txid_set.insert(*txid);
        }
        for (_, txid) in &invalidating_batches {
            txid_set.insert(*txid);
        }
        let txids: Vec<Hash32> = txid_set.into_iter().collect();

        let mut obs_by_txid = self.collect_tx_confirm_observations(&txids).await?;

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

        let eng = Arc::clone(&self.engine);
        let (next_seq, current_ts, local_sample) = tokio::task::spawn_blocking(move || {
            let replica = eng.bft_replica_state()?;
            let next_seq = replica.current_epoch_seq + 1;
            let ts = eng.info()?.epoch_timestamp;
            let sample = eng.sign_local_clock_sample_for_epoch(next_seq, now_unix)?;
            Ok::<_, FedError>((next_seq, ts, sample))
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let path_and_query = format!("/internal/v1/bft/clock-sample?epoch_seq={next_seq}");
        let peers = self.remote_peers(local_id);
        let mut set = JoinSet::new();
        for (_gid, url) in &peers {
            let Ok(headers) = self.build_peer_auth_headers(&path_and_query).await else {
                continue;
            };
            let client = self.http.clone();
            let endpoint = format!("{url}{path_and_query}");
            set.spawn(async move {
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
                read_bounded_json::<ClockSampleResponse>(resp, DEFAULT_PEER_MAX_BODY_BYTES)
                    .await
                    .ok()
            });
        }

        // H5 + M1: Verify each clock sample as it arrives and break early once `>= threshold`
        // valid samples exist (bounded by `sub_rpc_timeout <= 2s`).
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
                    let eng_v = Arc::clone(&self.engine);
                    let gid = sample.guardian_id;
                    let ts = sample.timestamp_unix;
                    let sig = sample.sig.clone();
                    let ok = tokio::task::spawn_blocking(move || {
                        let digest = clock_sample_digest(&fed_id, next_seq, gid, ts);
                        eng_v.quorum().verify_single_sig(gid, &digest, &sig).is_ok()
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
    ///
    /// Because BFT leadership rotates round-robin on every committed epoch (`(epoch_seq + view) % N`),
    /// committing `AdvanceClock` unconditionally at the start of every `>= 1s` sync tick would always
    /// hand off leadership before deposit/confirmation steps can commit. Instead:
    /// 1. Run `AdvanceClock` first ONLY for genesis bootstrap (`epoch_timestamp == 0`), OR when the
    ///    consensus clock lags wall clock by `>= clock_max_lag_secs` on even epochs (`next_seq % 2 == 0`),
    ///    ensuring bounded clock staleness without blocking L1 work during catch-up or heavy load.
    /// 2. Run the three L1 state-advancing phases (melt confirmations/refunds, deposit confirmations,
    ///    and `Broadcasting` melt reconciliation) in round-robin priority keyed by global `next_seq % 3`,
    ///    short-circuiting immediately once any committed epoch rotates leadership away.
    /// 3. If still leader after L1 work (idle tick), run `AdvanceClock` as the fallback heartbeat so
    ///    `epoch_timestamp` stays fresh and satisfies the leader-inactivity watchdog.
    pub async fn tick_distributed_l1_sync_leader(
        &self,
        clock_max_lag_secs: u64,
    ) -> DistributedSyncTickReport {
        let mut report = DistributedSyncTickReport::default();
        if !self.is_current_leader().await {
            return report;
        }

        let eng = Arc::clone(&self.engine);
        let (next_seq, current_ts) = match tokio::task::spawn_blocking(move || {
            let replica = eng.bft_replica_state()?;
            let ts = eng.info()?.epoch_timestamp;
            Ok::<_, FedError>((replica.current_epoch_seq + 1, ts))
        })
        .await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                eprintln!("[scruple-mint] distributed sync state error: {e}");
                return report;
            }
            Err(e) => {
                eprintln!("[scruple-mint] distributed sync join error: {e}");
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

        // Rotate L1 work priority across epochs using global `next_seq % 3`.
        const L1_PHASES: [u8; 3] = [0, 1, 2];
        let start = (next_seq % L1_PHASES.len() as u64) as usize;
        for offset in 0..L1_PHASES.len() {
            if !self.is_current_leader().await {
                break;
            }
            match L1_PHASES[(start + offset) % L1_PHASES.len()] {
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
                _ => unreachable!(),
            }
        }

        if !clock_attempted && self.is_current_leader().await {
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
        let eng = Arc::clone(&self.engine);
        let Ok(Ok(replica)) = tokio::task::spawn_blocking(move || eng.bft_replica_state()).await
        else {
            return false;
        };
        let next_seq = replica.current_epoch_seq + 1;
        let (view, _) = self.effective_view(next_seq, replica.current_view).await;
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
        codes::INVALID_ANCHOR_ROOT => FedError::InvalidAnchorRoot(0),
        codes::QUOTE_EXPIRED => FedError::QuoteExpired,
        codes::PAYMENT_REQUIRED => FedError::QuoteNotPaid(MintQuoteState::Unpaid),
        codes::INSUFFICIENT_HOT_LIQUIDITY => FedError::InsufficientHotLiquidity {
            required: 0,
            available: 0,
        },
        codes::CIRCUIT_BREAKER_TRIPPED => FedError::CircuitBreakerTripped(body.detail),
        codes::FEDERATION_MIGRATING => FedError::FederationMigrating,
        codes::SERVICE_UNAVAILABLE => FedError::PolicyViolation(body.detail),
        codes::INTERNAL_ERROR => FedError::Quorum(body.detail),
        _ => FedError::InvalidRequest(body.detail),
    }
}
