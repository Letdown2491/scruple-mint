//! Authenticated, replay-protected guardian-to-guardian `/internal/v1/bft/*` Axum router.
//!
//! Can be mounted either on a dedicated private `--peer-bind` listener (recommended for
//! WireGuard/Tailscale/private-LAN guardian meshes) OR merged onto the public router on
//! loopback / explicit opt-in (`--allow-public-peer-routes`). EVERY endpoint — both POST and
//! GET — is wrapped in a single authentication & replay-protection middleware that verifies
//! the sender's `x-bft-*` ML-DSA-65 headers (bound to `federation_id`, sender & recipient
//! guardian IDs, HTTP method, path+query, and BLAKE3 request body hash) inside
//! `tokio::task::spawn_blocking` (C4 + M1), enforces `±60s` replay windows + bounded nonce
//! replay tracking, and applies per-IP peer-port rate limiting.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, OriginalUri, Query, Request, State};
use axum::http::{
    header::{CONTENT_LENGTH, RETRY_AFTER},
    HeaderMap, HeaderName, HeaderValue, StatusCode,
};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use scruple_cash_core::Hash32;
use scruple_mint_fed::{
    BftActionOutcome, BftLogEntry, BftProposal, CommitVote, DepositObservation,
    FastConfReorgObservation, FedError, MeltPartialSig, PreCommitRequest, PreCommitVote,
    PrepareVote, ScrupleL1Rpc, StarkVerifier, TxConfirmObservation, ViewChangeMsg,
    DEFAULT_MAX_DEPOSIT_OBS_PER_POLL,
};

use crate::bft_driver::{
    peer_body_hash, ClockSampleResponse, CommitRequest, DistributedBftDriver,
    FinalizeCommitQcRequest, ForwardActionRequest, MeltSigRequest, TxObsRequest,
    ViewChangeResponse, DEFAULT_LOG_SYNC_MAX_BYTES,
};
use crate::error::{codes, spawn_blocking_api, spawn_blocking_join, ApiError, ApiJson};
use crate::rate_limit::{IpRateLimiter, RateLimitClass, RateLimitConfig};

/// Maximum JSON body size for `/internal/v1/bft/*` peer messages (`4 MiB`).
pub const DEFAULT_PEER_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum log entries returned per `GET /internal/v1/bft/log` request (also capped by
/// `DEFAULT_LOG_SYNC_MAX_BYTES = 2 MiB`, M5).
pub const MAX_LOG_PAGE_LIMIT: usize = 500;

/// Informational response header returned by `GET /internal/v1/bft/log` reporting the lowest
/// `epoch_seq` still retained in the responder's `BFT_LOG_TABLE` so a lagging guardian can detect
/// when all peers have pruned past its `local_seq + 1`.
pub const HEADER_BFT_LOG_EARLIEST_SEQ: &str = "x-bft-log-earliest-seq";

#[derive(Debug, Deserialize)]
pub struct LogQuery {
    #[serde(default = "default_from_seq")]
    pub from_seq: u64,
    #[serde(default = "default_log_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize)]
pub struct ClockSampleQuery {
    pub epoch_seq: Option<u64>,
}

fn default_from_seq() -> u64 {
    1
}

fn default_log_limit() -> usize {
    100
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PeerOkResponse {
    pub ok: bool,
}

/// Verified sender `guardian_id` attached by the peer authentication middleware to every
/// `/internal/v1/bft/*` request.
#[derive(Debug, Clone, Copy)]
struct AuthenticatedPeer(u8);

struct PeerAuthState<R: ScrupleL1Rpc, V: StarkVerifier> {
    driver: Arc<DistributedBftDriver<R, V>>,
    rate_limiter: Arc<IpRateLimiter>,
}

impl<R: ScrupleL1Rpc, V: StarkVerifier> Clone for PeerAuthState<R, V> {
    fn clone(&self) -> Self {
        Self {
            driver: Arc::clone(&self.driver),
            rate_limiter: Arc::clone(&self.rate_limiter),
        }
    }
}

/// Build the standalone `/internal/v1/bft/*` peer router backed by `Arc<DistributedBftDriver<R, V>>`
/// using the default peer-port rate limit configuration.
pub fn build_peer_router<R, V>(driver: Arc<DistributedBftDriver<R, V>>) -> Router
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    build_peer_router_with_rate_limit(
        driver,
        Arc::new(IpRateLimiter::new(RateLimitConfig::default())),
    )
}

/// Build the standalone `/internal/v1/bft/*` peer router with an explicit peer-port
/// [`IpRateLimiter`] (useful for custom deployments and deterministic rate-limit tests).
pub fn build_peer_router_with_rate_limit<R, V>(
    driver: Arc<DistributedBftDriver<R, V>>,
    rate_limiter: Arc<IpRateLimiter>,
) -> Router
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let auth_state = PeerAuthState {
        driver: Arc::clone(&driver),
        rate_limiter,
    };
    Router::new()
        .route(
            "/internal/v1/bft/forward",
            post(handle_peer_forward::<R, V>),
        )
        .route(
            "/internal/v1/bft/prepare",
            post(handle_peer_prepare::<R, V>),
        )
        .route(
            "/internal/v1/bft/pre-commit",
            post(handle_peer_pre_commit::<R, V>),
        )
        .route("/internal/v1/bft/commit", post(handle_peer_commit::<R, V>))
        .route(
            "/internal/v1/bft/commit-qc",
            post(handle_peer_commit_qc::<R, V>),
        )
        .route(
            "/internal/v1/bft/view-change",
            post(handle_peer_view_change::<R, V>),
        )
        .route("/internal/v1/bft/log", get(handle_peer_log::<R, V>))
        .route(
            "/internal/v1/bft/deposit-obs",
            get(handle_peer_deposit_obs::<R, V>),
        )
        .route(
            "/internal/v1/bft/fast-reorg-observations",
            get(handle_peer_fast_reorg_observations::<R, V>),
        )
        .route("/internal/v1/bft/tx-obs", post(handle_peer_tx_obs::<R, V>))
        .route(
            "/internal/v1/bft/melt-sig",
            post(handle_peer_melt_sig::<R, V>),
        )
        .route(
            "/internal/v1/bft/clock-sample",
            get(handle_peer_clock_sample::<R, V>),
        )
        .layer(middleware::from_fn_with_state(
            auth_state,
            peer_auth_middleware::<R, V>,
        ))
        .layer(DefaultBodyLimit::max(DEFAULT_PEER_MAX_BODY_BYTES))
        .with_state(driver)
}

fn map_auth_err(err: FedError) -> ApiError {
    match err {
        FedError::PolicyViolation(msg) => ApiError::rate_limited(msg),
        other => ApiError::unauthorized(other.to_string()),
    }
}

fn direct_peer_ip(req: &Request) -> IpAddr {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn rate_limited_response(retry_after: u64, detail: &str) -> Response {
    let mut resp =
        ApiError::rate_limited(format!("{detail}; retry after {retry_after}s")).into_response();
    resp.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(retry_after));
    resp
}

/// Router-wide authentication, replay-protection, body-integrity, and per-IP rate-limiting
/// middleware applied to EVERY `/internal/v1/bft/*` GET and POST route.
async fn peer_auth_middleware<R, V>(
    State(auth): State<PeerAuthState<R, V>>,
    req: Request,
    next: Next,
) -> Response
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let ip = direct_peer_ip(&req);

    // 1. Generous per-IP request ceiling + strict auth-failure circuit breaker BEFORE reading
    //    any body bytes or running ML-DSA-65 verification.
    if let Err(retry) = auth
        .rate_limiter
        .check_and_consume(ip, RateLimitClass::PeerRequest)
    {
        return rate_limited_response(retry, "peer request rate limit exceeded");
    }
    if let Err(retry) = auth
        .rate_limiter
        .check_available(ip, RateLimitClass::PeerAuthFailure)
    {
        return rate_limited_response(retry, "peer authentication failure rate limit exceeded");
    }

    // 2. Reject oversized Content-Length before reading body bytes.
    if let Some(len) = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if len > DEFAULT_PEER_MAX_BODY_BYTES {
            return ApiError::payload_too_large(format!(
                "peer request body {len} exceeds {DEFAULT_PEER_MAX_BODY_BYTES}-byte limit"
            ))
            .into_response();
        }
    }

    // 3. Parse x-bft-* headers and run zero-crypto read-only timestamp + replay pre-check BEFORE
    //    reading the body or running ML-DSA-65.
    let parsed_headers = match auth
        .driver
        .parse_and_precheck_peer_auth_headers(req.headers())
    {
        Ok(parsed) => parsed,
        Err(err) => {
            let _ = auth
                .rate_limiter
                .check_and_consume(ip, RateLimitClass::PeerAuthFailure);
            return map_auth_err(err).into_response();
        }
    };

    // Per-guardian-ID request & auth-failure rate limit so a single compromised guardian key
    // cannot bypass per-IP ceilings by rotating source IPs (C-03 / H-02).
    let claimed_gid = parsed_headers.guardian_id;
    if let Err(retry) = auth
        .rate_limiter
        .check_and_consume_guardian(claimed_gid, RateLimitClass::PeerRequest)
    {
        return rate_limited_response(retry, "per-guardian peer request rate limit exceeded");
    }
    if let Err(retry) = auth
        .rate_limiter
        .check_available_guardian(claimed_gid, RateLimitClass::PeerAuthFailure)
    {
        return rate_limited_response(
            retry,
            "per-guardian peer authentication failure rate limit exceeded",
        );
    }

    let method = req.method().as_str().to_string();
    let pq = req
        .extensions()
        .get::<OriginalUri>()
        .and_then(|u| u.0.path_and_query().map(|p| p.as_str().to_string()))
        .or_else(|| req.uri().path_and_query().map(|p| p.as_str().to_string()))
        .unwrap_or_else(|| req.uri().path().to_string());

    // 4. Read strictly bounded request body bytes and bind BLAKE3(body) into the ML-DSA-65 digest.
    let (mut parts, body) = req.into_parts();
    let body_bytes = match axum::body::to_bytes(body, DEFAULT_PEER_MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            let msg = err.to_string();
            if msg.to_ascii_lowercase().contains("length limit") {
                return ApiError::payload_too_large(format!(
                    "peer request body exceeds {DEFAULT_PEER_MAX_BODY_BYTES}-byte limit"
                ))
                .into_response();
            }
            return ApiError::bad_request(
                codes::INVALID_REQUEST,
                format!("failed to read peer request body: {msg}"),
            )
            .into_response();
        }
    };
    let body_hash = peer_body_hash(&body_bytes);

    // 5. Verify ML-DSA-65 signature off-runtime (`spawn_blocking`) and atomically record nonce.
    let verified_gid = match auth
        .driver
        .verify_parsed_peer_auth_headers(parsed_headers, &method, &pq, body_hash)
        .await
    {
        Ok(gid) => gid,
        Err(FedError::PolicyViolation(msg)) => {
            // Replay cache saturated with unexpired nonces: fail closed with 429 + Retry-After
            // rather than evicting unexpired entries (H-02).
            return rate_limited_response(5, &msg);
        }
        Err(err) => {
            let _ = auth
                .rate_limiter
                .check_and_consume(ip, RateLimitClass::PeerAuthFailure);
            let _ = auth
                .rate_limiter
                .check_and_consume_guardian(claimed_gid, RateLimitClass::PeerAuthFailure);
            return map_auth_err(err).into_response();
        }
    };

    parts.extensions.insert(AuthenticatedPeer(verified_gid));
    let req = Request::from_parts(parts, Body::from(body_bytes));
    next.run(req).await
}

/// Check proposal `federation_id` and trigger peer catch-up ONLY if this replica is more than 1
/// epoch behind `proposal.epoch_seq` (verifying `proposer_sig` before syncing so a lagging replica
/// never syncs on an unverified future proposal; in-sync proposals verify `proposer_sig` once
/// inside `engine.handle_prepare` / `handle_pre_commit` / `handle_commit`).
async fn verify_proposal_and_catchup<R, V>(
    driver: &DistributedBftDriver<R, V>,
    proposal: &Arc<BftProposal>,
    mismatch_msg: &'static str,
) -> Result<(), ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let eng_chk = Arc::clone(driver.engine());
    let prop_chk = Arc::clone(proposal);
    let needs_catchup = spawn_blocking_join(move || {
        if prop_chk.federation_id != eng_chk.federation_id() {
            return Err(FedError::Quorum(mismatch_msg.into()));
        }
        let replica = eng_chk.bft_replica_state()?;
        if prop_chk.epoch_seq > replica.current_epoch_seq + 1 {
            prop_chk.verify_proposer_sig(eng_chk.quorum())?;
            return Ok(true);
        }
        Ok(false)
    })
    .await?
    .map_err(map_auth_err)?;

    if needs_catchup {
        let _ = driver.sync_from_peers().await;
    }
    Ok(())
}

async fn handle_peer_forward<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    Extension(auth_peer): Extension<AuthenticatedPeer>,
    ApiJson(req): ApiJson<ForwardActionRequest>,
) -> Result<Json<BftActionOutcome>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    if req.from_guardian_id != auth_peer.0 {
        return Err(ApiError::unauthorized(format!(
            "forward from_guardian_id {} does not match authenticated peer {}",
            req.from_guardian_id, auth_peer.0
        )));
    }
    let outcome = driver.handle_forwarded_action(req).await?;
    Ok(Json(outcome))
}

async fn handle_peer_prepare<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    Extension(auth_peer): Extension<AuthenticatedPeer>,
    ApiJson(proposal): ApiJson<BftProposal>,
) -> Result<Json<PrepareVote>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    if proposal.proposer_id != auth_peer.0 {
        return Err(ApiError::unauthorized(format!(
            "prepare proposer_id {} does not match authenticated peer {}",
            proposal.proposer_id, auth_peer.0
        )));
    }
    let proposal = Arc::new(proposal);
    verify_proposal_and_catchup(&driver, &proposal, "proposal federation_id mismatch").await?;

    let engine = Arc::clone(driver.engine());
    let prop_run = Arc::clone(&proposal);
    let vote = spawn_blocking_api(move || engine.handle_prepare(&prop_run)).await?;
    driver.cache_proposal_arc(vote.proposal_hash, proposal);
    Ok(Json(vote))
}

/// Resolve the full [`BftProposal`] for a Phase-2 `PreCommit` or Phase-3 `Commit` request:
/// uses the inline proposal when supplied, otherwise looks up `expected_prop_hash` in the
/// guardian's bounded Phase-1 proposal cache, durable `BFT_LOCK_TABLE` lock, or committed
/// `BFT_LOG_TABLE` (returning HTTP `404` on cache miss so the leader transparently resends).
async fn resolve_peer_proposal<R, V>(
    driver: &DistributedBftDriver<R, V>,
    inline_proposal: Option<BftProposal>,
    expected_epoch_seq: u64,
    expected_prop_hash: Hash32,
) -> Result<Arc<BftProposal>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    if let Some(proposal) = inline_proposal {
        return Ok(Arc::new(proposal));
    }
    if let Some(cached) = driver.get_cached_proposal_arc(&expected_prop_hash) {
        return Ok(cached);
    }
    let engine = Arc::clone(driver.engine());
    let persisted = spawn_blocking_api(move || {
        if let Ok(replica) = engine.bft_replica_state() {
            if let Some(locked) = replica.locked_proposal {
                if locked.envelope_digest() == expected_prop_hash {
                    return Ok(Some(*locked));
                }
            }
        }
        if let Ok(mut entries) = engine.bft_log_from(expected_epoch_seq, 1) {
            if let Some(entry) = entries.pop() {
                if entry.epoch_seq == expected_epoch_seq
                    && entry.proposal.envelope_digest() == expected_prop_hash
                {
                    return Ok(Some(entry.proposal));
                }
            }
        }
        Ok(None)
    })
    .await?;

    if let Some(proposal) = persisted {
        let proposal = Arc::new(proposal);
        driver.cache_proposal_arc(expected_prop_hash, Arc::clone(&proposal));
        return Ok(proposal);
    }
    Err(ApiError::new(
        StatusCode::NOT_FOUND,
        codes::NOT_FOUND,
        format!(
            "proposal {} not cached on peer; resend full proposal",
            hex::encode(expected_prop_hash)
        ),
    ))
}

async fn handle_peer_pre_commit<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    Extension(auth_peer): Extension<AuthenticatedPeer>,
    ApiJson(req): ApiJson<PreCommitRequest>,
) -> Result<Json<PreCommitVote>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let proposal = resolve_peer_proposal(
        &driver,
        req.proposal,
        req.prepare_qc.epoch_seq,
        req.prepare_qc.proposal_hash,
    )
    .await?;
    if proposal.proposer_id != auth_peer.0 {
        return Err(ApiError::unauthorized(format!(
            "pre-commit proposal proposer_id {} does not match authenticated peer {}",
            proposal.proposer_id, auth_peer.0
        )));
    }
    verify_proposal_and_catchup(
        &driver,
        &proposal,
        "pre-commit proposal federation_id mismatch",
    )
    .await?;

    let engine = Arc::clone(driver.engine());
    let prop_run = Arc::clone(&proposal);
    let vote =
        spawn_blocking_api(move || engine.handle_pre_commit(&prop_run, &req.prepare_qc)).await?;
    driver.cache_proposal_arc(vote.proposal_hash, proposal);
    Ok(Json(vote))
}

async fn handle_peer_commit<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    Extension(auth_peer): Extension<AuthenticatedPeer>,
    ApiJson(req): ApiJson<CommitRequest>,
) -> Result<Json<CommitVote>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let proposal = resolve_peer_proposal(
        &driver,
        req.proposal,
        req.prepare_qc.epoch_seq,
        req.prepare_qc.proposal_hash,
    )
    .await?;
    if proposal.proposer_id != auth_peer.0 {
        return Err(ApiError::unauthorized(format!(
            "commit proposal proposer_id {} does not match authenticated peer {}",
            proposal.proposer_id, auth_peer.0
        )));
    }
    verify_proposal_and_catchup(&driver, &proposal, "commit proposal federation_id mismatch")
        .await?;

    let engine = Arc::clone(driver.engine());
    let (vote, _outcome) = spawn_blocking_api(move || {
        engine.handle_commit(&proposal, &req.prepare_qc, &req.pre_commit_qc)
    })
    .await?;
    Ok(Json(vote))
}

async fn handle_peer_commit_qc<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    ApiJson(req): ApiJson<FinalizeCommitQcRequest>,
) -> Result<Json<PeerOkResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(driver.engine());
    if req.federation_id != engine.federation_id() {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            "commit-qc federation_id mismatch",
        ));
    }
    let res = spawn_blocking_join(move || {
        engine.handle_finalize_commit_qc(req.epoch_seq, &req.commit_qc)
    })
    .await?;

    match res {
        Ok(()) => Ok(Json(PeerOkResponse { ok: true })),
        Err(FedError::NotFound(_)) => {
            let _ = driver.sync_from_peers().await;
            Ok(Json(PeerOkResponse { ok: true }))
        }
        Err(e) => Err(e.into()),
    }
}

async fn handle_peer_view_change<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    Extension(auth_peer): Extension<AuthenticatedPeer>,
    ApiJson(msg): ApiJson<ViewChangeMsg>,
) -> Result<Json<ViewChangeResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    if msg.sender_id != auth_peer.0 {
        return Err(ApiError::unauthorized(format!(
            "view-change sender_id {} does not match authenticated peer {}",
            msg.sender_id, auth_peer.0
        )));
    }
    let resp = driver.handle_incoming_view_change(msg).await?;
    Ok(Json(resp))
}

async fn handle_peer_log<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    Query(q): Query<LogQuery>,
) -> Result<(HeaderMap, Json<Vec<BftLogEntry>>), ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(driver.engine());
    let from_seq = q.from_seq.max(1);
    let limit = q.limit.clamp(1, MAX_LOG_PAGE_LIMIT);
    // M5: Enforce 2 MiB JSON serialized byte budget well below `DEFAULT_PEER_MAX_BODY_BYTES`.
    let (entries, earliest_seq) = spawn_blocking_api(move || {
        let entries = engine.bft_log_from_budget(from_seq, limit, DEFAULT_LOG_SYNC_MAX_BYTES)?;
        let earliest = engine.earliest_bft_log_seq()?;
        Ok((entries, earliest))
    })
    .await?;
    let mut resp_headers = HeaderMap::new();
    if let Some(earliest) = earliest_seq {
        resp_headers.insert(
            HeaderName::from_static(HEADER_BFT_LOG_EARLIEST_SEQ),
            HeaderValue::from(earliest),
        );
    }
    Ok((resp_headers, Json(entries)))
}

async fn handle_peer_deposit_obs<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
) -> Result<Json<Vec<DepositObservation>>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(driver.engine());
    let obs = spawn_blocking_api(move || {
        engine.collect_local_deposit_observations_bounded(DEFAULT_MAX_DEPOSIT_OBS_PER_POLL, false)
    })
    .await?;
    Ok(Json(obs))
}

async fn handle_peer_fast_reorg_observations<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
) -> Result<Json<Vec<FastConfReorgObservation>>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(driver.engine());
    let obs = spawn_blocking_api(move || engine.collect_local_fast_reorg_observations()).await?;
    Ok(Json(obs))
}

async fn handle_peer_tx_obs<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    Extension(auth_peer): Extension<AuthenticatedPeer>,
    ApiJson(req): ApiJson<TxObsRequest>,
) -> Result<Json<Vec<TxConfirmObservation>>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    if req.from_guardian_id != auth_peer.0 {
        return Err(ApiError::unauthorized(format!(
            "tx-obs from_guardian_id {} does not match authenticated peer {}",
            req.from_guardian_id, auth_peer.0
        )));
    }
    driver
        .precheck_peer_replay_nonce_sync(req.from_guardian_id, req.timestamp_unix, req.nonce)
        .map_err(map_auth_err)?;

    let req = Arc::new(req);
    let eng_v = Arc::clone(driver.engine());
    let req_v = Arc::clone(&req);
    spawn_blocking_join(move || {
        if req_v.federation_id != eng_v.federation_id() {
            return Err(FedError::Quorum("tx-obs federation_id mismatch".into()));
        }
        req_v.verify(eng_v.quorum())
    })
    .await?
    .map_err(map_auth_err)?;

    driver
        .record_peer_replay_nonce_sync(req.from_guardian_id, req.timestamp_unix, req.nonce)
        .map_err(map_auth_err)?;

    if req.txids.len() > 256 {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            "tx-obs txids length exceeds cap of 256",
        ));
    }
    let engine = Arc::clone(driver.engine());
    let obs = spawn_blocking_api(move || engine.collect_local_tx_observations(&req.txids)).await?;
    Ok(Json(obs))
}

async fn sign_local_batch<R, V>(
    driver: &DistributedBftDriver<R, V>,
    batch_id: String,
    is_anti_zombie: bool,
) -> Result<Result<MeltPartialSig, FedError>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(driver.engine());
    spawn_blocking_join(move || {
        if is_anti_zombie {
            engine.sign_local_anti_zombie_sweep(&batch_id)
        } else {
            engine.sign_local_melt_batch(&batch_id)
        }
    })
    .await
}

async fn handle_peer_melt_sig<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    Extension(auth_peer): Extension<AuthenticatedPeer>,
    ApiJson(req): ApiJson<MeltSigRequest>,
) -> Result<Json<MeltPartialSig>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    if req.from_guardian_id != auth_peer.0 {
        return Err(ApiError::unauthorized(format!(
            "melt-sig from_guardian_id {} does not match authenticated peer {}",
            req.from_guardian_id, auth_peer.0
        )));
    }
    driver
        .precheck_peer_replay_nonce_sync(req.from_guardian_id, req.timestamp_unix, req.nonce)
        .map_err(map_auth_err)?;

    let req = Arc::new(req);
    let eng_v = Arc::clone(driver.engine());
    let req_v = Arc::clone(&req);
    spawn_blocking_join(move || {
        if req_v.federation_id != eng_v.federation_id() {
            return Err(FedError::Quorum("melt-sig federation_id mismatch".into()));
        }
        req_v.verify(eng_v.quorum())
    })
    .await?
    .map_err(map_auth_err)?;

    driver
        .record_peer_replay_nonce_sync(req.from_guardian_id, req.timestamp_unix, req.nonce)
        .map_err(map_auth_err)?;

    match sign_local_batch(&driver, req.batch_id.clone(), req.is_anti_zombie).await? {
        Ok(ps) => Ok(Json(ps)),
        Err(FedError::NotFound(_)) => {
            let _ = driver.sync_from_peers().await;
            let retry =
                sign_local_batch(&driver, req.batch_id.clone(), req.is_anti_zombie).await??;
            Ok(Json(retry))
        }
        Err(e) => Err(e.into()),
    }
}

async fn handle_peer_clock_sample<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    Query(q): Query<ClockSampleQuery>,
) -> Result<Json<ClockSampleResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(driver.engine());
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let requested_seq = q.epoch_seq;
    let (epoch_seq, guardian_id, timestamp_unix, sig) = spawn_blocking_api(move || {
        let expected_next = engine.bft_replica_state()?.current_epoch_seq + 1;
        // H-05: Refuse to pre-sign clock samples for arbitrary future or stale epochs.
        // `epoch_seq == 0` is reserved for reachability probes (`probe_leader_reachable`) and
        // can never match any valid BFT proposal (`epoch_seq >= 1`).
        let seq = match requested_seq {
            None => expected_next,
            Some(0) => 0,
            Some(s) if s == expected_next => s,
            Some(s) => {
                return Err(FedError::InvalidRequest(format!(
                    "clock-sample epoch_seq {s} != expected next epoch {expected_next}"
                )));
            }
        };
        let (gid, ts, sig) = engine.sign_local_clock_sample_for_epoch(seq, now_unix)?;
        Ok((seq, gid, ts, sig))
    })
    .await?;

    Ok(Json(ClockSampleResponse {
        epoch_seq,
        guardian_id,
        timestamp_unix,
        sig,
    }))
}
