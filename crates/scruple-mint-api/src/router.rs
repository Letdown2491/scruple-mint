//! Axum HTTP/JSON router exposing every SIP-0002 §6 guardian gateway endpoint backed by
//! `Arc<FederationEngine<R, V>>`, with per-IP token-bucket rate limiting, strict JSON body
//! limits, and parallel off-lock STARK pre-verification via `tokio::task::spawn_blocking`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, State};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::request::Parts;
use axum::http::HeaderMap;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;

use scruple_cash_core::{
    compute_melt_bind_digest_with_refund, compute_swap_bind_digest, parse_bech32m_for_network,
    CheckStateRequest, CheckStateResponse, FederationInfo, MeltQuote, MeltQuoteRequest,
    MeltRequest, MeltResponse, MerklePathResponse, MerkleRootResponse, MerkleSubtreeResponse,
    MintQuote, MintQuoteRequest, MintRequest, MintResponse, RestoreRequest, RestoreResponse,
    SwapRequest, SwapResponse, BEARER_LOCK_HASH, MAX_STARK_PROOF_BYTES, MAX_SWAP_INPUTS,
    MAX_SWAP_OUTPUTS, MIN_SWAP_INPUTS,
};
use scruple_mint_fed::{
    BftAction, BftActionOutcome, FedError, FederationEngine, ScrupleL1Rpc, StarkVerifier,
    SwapMeltStatement, VaultReservesSnapshot,
};

use crate::bft_driver::DistributedBftDriver;
use crate::error::{codes, ApiError, ApiJson};
use crate::home::{render_home_page, DEFAULT_EXPLORER_BASE_URL};
use crate::peer_router::build_peer_router;
use crate::rate_limit::{IpRateLimiter, RateLimitClass, RateLimitConfig};

/// Default hard HTTP JSON request body cap (`256 KiB`, comfortably above a `64 KiB` base64 STARK).
pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024;

/// Pure-Rust IPv4/IPv6 CIDR block used to validate trusted reverse proxies before honoring
/// forwarded client IP headers (#2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    pub network: IpAddr,
    pub prefix_len: u8,
}

impl IpCidr {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("empty CIDR entry".into());
        }
        if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
            let network: IpAddr = ip_str
                .trim()
                .parse()
                .map_err(|e| format!("invalid IP {ip_str:?} in CIDR {trimmed:?}: {e}"))?;
            let max_bits = match network {
                IpAddr::V4(_) => 32u8,
                IpAddr::V6(_) => 128u8,
            };
            let prefix_len: u8 = prefix_str.trim().parse().map_err(|e| {
                format!("invalid prefix length {prefix_str:?} in CIDR {trimmed:?}: {e}")
            })?;
            if prefix_len > max_bits {
                return Err(format!(
                    "CIDR prefix length {prefix_len} exceeds {max_bits} in {trimmed:?}"
                ));
            }
            Ok(Self {
                network,
                prefix_len,
            })
        } else {
            let network: IpAddr = trimmed
                .parse()
                .map_err(|e| format!("invalid IP {trimmed:?}: {e}"))?;
            let prefix_len = match network {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Ok(Self {
                network,
                prefix_len,
            })
        }
    }

    pub fn loopback_defaults() -> Vec<Self> {
        vec![
            Self {
                network: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
                prefix_len: 8,
            },
            Self {
                network: IpAddr::V6(Ipv6Addr::LOCALHOST),
                prefix_len: 128,
            },
        ]
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        // Normalize IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1` -> `127.0.0.1`) so dual-stack
        // `[::]` listeners match IPv4 proxy CIDRs like `127.0.0.0/8` cleanly.
        let net_canon = self.network.to_canonical();
        let ip_canon = ip.to_canonical();
        let effective_prefix = match (self.network, net_canon) {
            (IpAddr::V6(_), IpAddr::V4(_)) => self.prefix_len.saturating_sub(96),
            _ => self.prefix_len,
        };
        match (net_canon, ip_canon) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                if effective_prefix == 0 {
                    return true;
                }
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(effective_prefix))
                    .unwrap_or(0);
                (u32::from(net) & mask) == (u32::from(addr) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                if effective_prefix == 0 {
                    return true;
                }
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(effective_prefix))
                    .unwrap_or(0);
                (u128::from(net) & mask) == (u128::from(addr) & mask)
            }
            _ => false,
        }
    }
}

/// Configuration for the HTTP/JSON gateway router.
#[derive(Debug, Clone)]
pub struct ApiConfig {
    pub max_body_bytes: usize,
    pub max_stark_proof_bytes: usize,
    pub rate_limit: RateLimitConfig,
    /// When `true`, extract client IP from proxy headers ONLY when the direct TCP peer matches
    /// `trusted_proxy_cidrs` (default loopback `127.0.0.0/8, ::1/128`, #2).
    pub trust_forwarded_for: bool,
    /// Number of trusted reverse-proxy hops appending to `X-Forwarded-For` (default `1`, picking
    /// `parts[parts.len() - trusted_proxy_hops]` across ALL `X-Forwarded-For` headers, M1A + #2).
    pub trusted_proxy_hops: usize,
    /// Direct peer IP/CIDR allowlist permitted to supply forwarded client IP headers.
    pub trusted_proxy_cidrs: Vec<IpCidr>,
    /// Optional single-value proxy-overwritten header (e.g. `"cf-connecting-ip"` or `"x-real-ip"`).
    /// When set alongside `trust_forwarded_for`, this header is used instead of `X-Forwarded-For`.
    pub client_ip_header: Option<String>,
    /// Base URL of the Scruple block explorer linked from the mint home page.
    pub explorer_base_url: String,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_stark_proof_bytes: MAX_STARK_PROOF_BYTES,
            rate_limit: RateLimitConfig::default(),
            trust_forwarded_for: false,
            trusted_proxy_hops: 1,
            trusted_proxy_cidrs: IpCidr::loopback_defaults(),
            client_ip_header: None,
            explorer_base_url: DEFAULT_EXPLORER_BASE_URL.to_string(),
        }
    }
}

/// Shared Axum router state holding the federation engine, optional v0.2 distributed BFT driver,
/// off-lock STARK verifier, per-IP rate limiter, and gateway configuration.
pub struct ApiState<R: ScrupleL1Rpc, V: StarkVerifier> {
    pub engine: Arc<FederationEngine<R, V>>,
    pub bft_driver: Option<Arc<DistributedBftDriver<R, V>>>,
    pub pre_verifier: Arc<V>,
    pub rate_limiter: Arc<IpRateLimiter>,
    pub config: ApiConfig,
}

impl<R: ScrupleL1Rpc, V: StarkVerifier> Clone for ApiState<R, V> {
    fn clone(&self) -> Self {
        Self {
            engine: Arc::clone(&self.engine),
            bft_driver: self.bft_driver.as_ref().map(Arc::clone),
            pre_verifier: Arc::clone(&self.pre_verifier),
            rate_limiter: Arc::clone(&self.rate_limiter),
            config: self.config.clone(),
        }
    }
}

impl<R: ScrupleL1Rpc, V: StarkVerifier + Default> ApiState<R, V> {
    pub fn new(engine: Arc<FederationEngine<R, V>>, config: ApiConfig) -> Self {
        Self::with_verifier(engine, Arc::new(V::default()), config)
    }
}

impl<R: ScrupleL1Rpc, V: StarkVerifier> ApiState<R, V> {
    pub fn with_verifier(
        engine: Arc<FederationEngine<R, V>>,
        pre_verifier: Arc<V>,
        config: ApiConfig,
    ) -> Self {
        let rate_limiter = Arc::new(IpRateLimiter::new(config.rate_limit.clone()));
        Self {
            engine,
            bft_driver: None,
            pre_verifier,
            rate_limiter,
            config,
        }
    }

    /// Attach a v0.2 [`DistributedBftDriver`] so all public client write endpoints route through
    /// multi-server 2-Phase BFT consensus (`3M > 2N`).
    pub fn with_bft_driver(mut self, driver: Arc<DistributedBftDriver<R, V>>) -> Self {
        self.bft_driver = Some(driver);
        self
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: &'static str,
}

/// Build the complete SIP-0002 §6 `axum::Router` (without `/internal/v1/bft/*` peer routes;
/// use [`build_router_with_peers`] to merge peer routes on the same listener, or mount
/// [`crate::build_peer_router`] on a dedicated `--peer-bind` private listener).
pub fn build_router<R, V>(state: ApiState<R, V>) -> Router
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    build_router_with_peers(state, false)
}

/// Build the SIP-0002 §6 public router and optionally merge the authenticated `/internal/v1/bft/*`
/// peer router when `mount_peer_routes == true` and `state.bft_driver.is_some()`.
pub fn build_router_with_peers<R, V>(state: ApiState<R, V>, mount_peer_routes: bool) -> Router
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let max_body = state.config.max_body_bytes;
    let maybe_driver = if mount_peer_routes {
        state.bft_driver.as_ref().map(Arc::clone)
    } else {
        None
    };
    let public = Router::new()
        .route("/", get(handle_home::<R, V>))
        .route("/health", get(handle_health))
        .route("/v1/info", get(handle_info::<R, V>))
        .route("/v1/reserves", get(handle_reserves::<R, V>))
        .route("/v1/merkle/root/{tree_id}", get(handle_merkle_root::<R, V>))
        .route(
            "/v1/merkle/path/{tree_id}/{leaf_index}",
            get(handle_merkle_path::<R, V>),
        )
        .route(
            "/v1/merkle/subtree/{tree_id}/{bucket_index}",
            get(handle_merkle_subtree::<R, V>),
        )
        .route("/v1/mint/quote/xsl", post(handle_create_mint_quote::<R, V>))
        .route(
            "/v1/mint/quote/xsl/{quote_id}",
            get(handle_get_mint_quote::<R, V>),
        )
        .route("/v1/mint/xsl", post(handle_mint::<R, V>))
        .route("/v1/swap", post(handle_swap::<R, V>))
        .route("/v1/melt/quote/xsl", post(handle_create_melt_quote::<R, V>))
        .route(
            "/v1/melt/quote/xsl/{quote_id}",
            get(handle_get_melt_quote::<R, V>),
        )
        .route("/v1/melt/xsl", post(handle_melt::<R, V>))
        .route("/v1/checkstate", post(handle_checkstate::<R, V>))
        .route("/v1/restore", post(handle_restore::<R, V>))
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state);

    match maybe_driver {
        Some(driver) => public.merge(build_peer_router(driver)),
        None => public,
    }
}

/// Serve a router on a pre-bound `TcpListener` with peer `ConnectInfo<SocketAddr>` and graceful
/// shutdown via `shutdown_rx`.
pub async fn serve_listener(
    listener: TcpListener,
    router: Router,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<()> {
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        while !*shutdown_rx.borrow() {
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
}

/// Optional peer socket address extractor that reads `ConnectInfo<SocketAddr>` from request
/// extensions without failing when invoked via in-memory `Router::oneshot` tests.
#[derive(Debug, Clone, Copy)]
struct MaybePeerAddr(Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for MaybePeerAddr {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let addr = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0);
        Ok(Self(addr))
    }
}

fn extract_client_ip(peer_addr: MaybePeerAddr, headers: &HeaderMap, config: &ApiConfig) -> IpAddr {
    let direct_ip = peer_addr
        .0
        .map(|s| s.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    if !config.trust_forwarded_for {
        return direct_ip;
    }
    // #2: NEVER trust forwarded headers from untrusted direct TCP peers!
    if !config
        .trusted_proxy_cidrs
        .iter()
        .any(|c| c.contains(direct_ip))
    {
        return direct_ip;
    }
    if let Some(ref hdr_name) = config.client_ip_header {
        let name = hdr_name.trim().to_ascii_lowercase();
        if !name.is_empty() {
            if let Some(ip) = headers
                .get_all(name.as_str())
                .iter()
                .filter_map(|v| v.to_str().ok())
                .rev()
                .find_map(|s| s.trim().parse::<IpAddr>().ok())
            {
                return ip;
            }
            return direct_ip;
        }
    }
    // M1A + #2: Aggregate ALL `X-Forwarded-For` header values in arrival order (`get_all`, NEVER
    // `get`, which reads only the first attacker-controlled header when a proxy appends a second!)
    // and select `parts[parts.len() - hops]` (falling back to `direct_ip` if fewer than `hops`).
    let hops = config.trusted_proxy_hops.max(1);
    let mut parts: Vec<&str> = Vec::new();
    for val in headers.get_all("x-forwarded-for") {
        if let Ok(s) = val.to_str() {
            parts.extend(s.split(',').map(str::trim).filter(|p| !p.is_empty()));
        }
    }
    if parts.len() >= hops {
        let idx = parts.len() - hops;
        if let Ok(ip) = parts[idx].parse::<IpAddr>() {
            return ip;
        }
    }
    direct_ip
}

fn enforce_rate_limit<R: ScrupleL1Rpc, V: StarkVerifier>(
    state: &ApiState<R, V>,
    peer_addr: MaybePeerAddr,
    headers: &HeaderMap,
    class: RateLimitClass,
) -> Result<IpAddr, ApiError> {
    let ip = extract_client_ip(peer_addr, headers, &state.config);
    state
        .rate_limiter
        .check_and_consume(ip, class)
        .map_err(|retry_secs| {
            ApiError::rate_limited(format!(
                "rate limit exceeded for {ip}; retry after {retry_secs}s"
            ))
        })?;
    Ok(ip)
}

fn decode_and_cap_stark_proof(b64: &str, max_bytes: usize) -> Result<Vec<u8>, ApiError> {
    let trimmed = b64.trim();
    // Fast pre-check before allocating base64 decode buffer.
    let max_b64_len = (max_bytes * 4).div_ceil(3) + 8;
    if trimmed.len() > max_b64_len {
        return Err(ApiError::bad_request(
            codes::PROOF_TOO_LARGE,
            format!("STARK proof exceeds maximum size of {max_bytes} bytes"),
        ));
    }
    let decoded = BASE64_STD.decode(trimmed.as_bytes()).map_err(|e| {
        ApiError::bad_request(
            codes::INVALID_REQUEST,
            format!("invalid stark_proof_b64: {e}"),
        )
    })?;
    if decoded.is_empty() {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            "STARK proof cannot be empty",
        ));
    }
    if decoded.len() > max_bytes {
        return Err(ApiError::bad_request(
            codes::PROOF_TOO_LARGE,
            format!(
                "STARK proof length {} exceeds maximum {max_bytes} bytes",
                decoded.len()
            ),
        ));
    }
    Ok(decoded)
}

async fn handle_home<R, V>(
    State(state): State<ApiState<R, V>>,
) -> Result<(HeaderMap, Html<String>), ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(&state.engine);
    let (info, reserves) = tokio::task::spawn_blocking(move || {
        let info = engine.info()?;
        let reserves = engine.reserves_snapshot()?;
        Ok::<_, scruple_mint_fed::FedError>((info, reserves))
    })
    .await
    .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;

    let html = render_home_page(&info, &reserves, &state.config.explorer_base_url);
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    Ok((headers, Html(html)))
}

async fn handle_health() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

async fn handle_info<R, V>(
    State(state): State<ApiState<R, V>>,
) -> Result<Json<FederationInfo>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(&state.engine);
    let info = tokio::task::spawn_blocking(move || engine.info())
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(info))
}

async fn handle_reserves<R, V>(
    State(state): State<ApiState<R, V>>,
) -> Result<Json<VaultReservesSnapshot>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(&state.engine);
    let reserves = tokio::task::spawn_blocking(move || engine.reserves_snapshot())
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(reserves))
}

async fn handle_merkle_root<R, V>(
    State(state): State<ApiState<R, V>>,
    Path(tree_id): Path<u32>,
) -> Result<Json<MerkleRootResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(&state.engine);
    let mut resp = tokio::task::spawn_blocking(move || engine.merkle_root(tree_id))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;

    // On a freshly bootstrapped v0.2 distributed cluster before Epoch 1 commits, `merkle_root`
    // only has 1 local signature. Lazily trigger distributed BFT clock bootstrap (`AdvanceClock`)
    // so wallets calling `GET /v1/merkle/root/{tree_id}` immediately receive full `$M$-of-$N$`
    // ML-DSA-65 attestations + synchronized median Unix timestamp.
    if let Some(driver) = &state.bft_driver {
        let threshold = usize::from(state.engine.quorum().threshold);
        if resp.epoch_id == 0
            && resp.guardian_sigs.len() < threshold
            && driver.tick_distributed_clock().await.is_ok()
        {
            let eng2 = Arc::clone(&state.engine);
            if let Ok(Ok(refreshed)) =
                tokio::task::spawn_blocking(move || eng2.merkle_root(tree_id)).await
            {
                resp = refreshed;
            }
        }
    }

    Ok(Json(resp))
}

async fn handle_merkle_path<R, V>(
    State(state): State<ApiState<R, V>>,
    Path((tree_id, leaf_index)): Path<(u32, u32)>,
) -> Result<Json<MerklePathResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(&state.engine);
    let resp = tokio::task::spawn_blocking(move || engine.merkle_path(tree_id, leaf_index))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(resp))
}

async fn handle_merkle_subtree<R, V>(
    State(state): State<ApiState<R, V>>,
    Path((tree_id, bucket_index)): Path<(u32, u32)>,
) -> Result<Json<MerkleSubtreeResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(&state.engine);
    let resp = tokio::task::spawn_blocking(move || engine.merkle_subtree(tree_id, bucket_index))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(resp))
}

async fn handle_create_mint_quote<R, V>(
    State(state): State<ApiState<R, V>>,
    connect_info: MaybePeerAddr,
    headers: HeaderMap,
    ApiJson(req): ApiJson<MintQuoteRequest>,
) -> Result<Json<MintQuote>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let client_ip = enforce_rate_limit(&state, connect_info, &headers, RateLimitClass::Quote)?;
    let cap_reservation = if state.config.rate_limit.max_active_unpaid_mint_quotes_per_ip > 0 {
        let eng_chk = Arc::clone(&state.engine);
        let rl_chk = Arc::clone(&state.rate_limiter);
        let res = tokio::task::spawn_blocking(move || {
            let now_ts = eng_chk.info().map(|i| i.epoch_timestamp).unwrap_or(0);
            rl_chk.reserve_mint_quote_slot(client_ip, |qid| match eng_chk.get_mint_quote(qid) {
                Ok(q) => {
                    matches!(
                        q.state,
                        scruple_cash_core::MintQuoteState::Unpaid
                            | scruple_cash_core::MintQuoteState::SeenMempool
                    ) && q.confirmations == 0
                        && now_ts <= q.expiry_unix
                }
                Err(_) => false,
            })
        })
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))?;
        match res {
            Ok(guard) => guard,
            Err(cap) => {
                return Err(ApiError::rate_limited(format!(
                    "per-IP active unpaid mint quote limit reached ({cap}/{cap}) for {client_ip}; pay or wait for existing quotes to expire"
                )));
            }
        }
    } else {
        None
    };
    let quote = if let Some(driver) = &state.bft_driver {
        let outcome = driver.execute_create_mint_quote(&req).await?;
        let BftActionOutcome::MintQuote(quote) = outcome else {
            return Err(ApiError::internal(
                "unexpected BFT outcome for CreateMintQuote",
            ));
        };
        quote
    } else {
        let engine = Arc::clone(&state.engine);
        tokio::task::spawn_blocking(move || engine.create_mint_quote(req))
            .await
            .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??
    };
    if let Some(guard) = cap_reservation {
        guard.commit(quote.quote_id.clone());
    }
    Ok(Json(quote))
}

async fn handle_get_mint_quote<R, V>(
    State(state): State<ApiState<R, V>>,
    Path(quote_id): Path<String>,
) -> Result<Json<MintQuote>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(&state.engine);
    let quote = tokio::task::spawn_blocking(move || engine.get_mint_quote(&quote_id))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(quote))
}

async fn handle_mint<R, V>(
    State(state): State<ApiState<R, V>>,
    connect_info: MaybePeerAddr,
    headers: HeaderMap,
    ApiJson(req): ApiJson<MintRequest>,
) -> Result<Json<MintResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    enforce_rate_limit(&state, connect_info, &headers, RateLimitClass::Mint)?;
    // H4: Fast-path idempotency check BEFORE proposing a new BFT epoch!
    let engine_cache = Arc::clone(&state.engine);
    let req_for_cache = req.clone();
    if let Some(cached) =
        tokio::task::spawn_blocking(move || engine_cache.cached_mint_response(&req_for_cache))
            .await
            .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??
    {
        return Ok(Json(cached));
    }
    if let Some(driver) = &state.bft_driver {
        // M1B: Cheap local DB pre-validation BEFORE forwarding to leader / taking commit_lock!
        let eng_pre = Arc::clone(&state.engine);
        let req_pre = req.clone();
        let pre_res = tokio::task::spawn_blocking(move || eng_pre.pre_validate_mint(&req_pre))
            .await
            .map_err(|e| ApiError::internal(format!("worker join error: {e}")))?;
        if let Err(err) = pre_res {
            if matches!(err, FedError::NotFound(_) | FedError::QuoteNotPaid(_))
                && driver.maybe_lazy_sync(Duration::from_secs(1)).await > 0
            {
                let eng_re = Arc::clone(&state.engine);
                let req_re = req.clone();
                if let Some(cached) =
                    tokio::task::spawn_blocking(move || eng_re.cached_mint_response(&req_re))
                        .await
                        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??
                {
                    return Ok(Json(cached));
                }
                let eng_re2 = Arc::clone(&state.engine);
                let req_re2 = req.clone();
                tokio::task::spawn_blocking(move || eng_re2.pre_validate_mint(&req_re2))
                    .await
                    .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
            } else {
                return Err(err.into());
            }
        }

        let outcome = driver.execute_action(BftAction::Mint { req }).await?;
        let BftActionOutcome::MintResponse(resp) = outcome else {
            return Err(ApiError::internal("unexpected BFT outcome for Mint"));
        };
        return Ok(Json(resp));
    }
    let engine = Arc::clone(&state.engine);
    let resp = tokio::task::spawn_blocking(move || engine.mint(req))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(resp))
}

async fn handle_swap<R, V>(
    State(state): State<ApiState<R, V>>,
    connect_info: MaybePeerAddr,
    headers: HeaderMap,
    ApiJson(req): ApiJson<SwapRequest>,
) -> Result<Json<SwapResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    enforce_rate_limit(&state, connect_info, &headers, RateLimitClass::SwapOrMelt)?;

    // 1. Early size-cap & structural rejection BEFORE off-lock STARK verification or engine entry.
    if req.nullifiers.len() < MIN_SWAP_INPUTS || req.nullifiers.len() > MAX_SWAP_INPUTS {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            format!(
                "nullifier count {} out of range {MIN_SWAP_INPUTS}..={MAX_SWAP_INPUTS}",
                req.nullifiers.len()
            ),
        ));
    }
    if req.out_commitments.len() > MAX_SWAP_OUTPUTS {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            format!(
                "out_commitments count {} exceeds max {MAX_SWAP_OUTPUTS}",
                req.out_commitments.len()
            ),
        ));
    }
    if req.in_lock_hashes.len() != req.nullifiers.len() {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            "in_lock_hashes length must equal nullifiers length",
        ));
    }

    // Fast-path idempotency check BEFORE running expensive off-lock STARK verification
    // (prevents retry DoS amplification and returns cached receipt immediately on identical retry).
    let engine_cache = Arc::clone(&state.engine);
    let req_for_cache = req.clone();
    if let Some(cached) =
        tokio::task::spawn_blocking(move || engine_cache.cached_swap_response(&req_for_cache))
            .await
            .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??
    {
        return Ok(Json(cached));
    }

    let proof_bytes =
        decode_and_cap_stark_proof(&req.stark_proof_b64, state.config.max_stark_proof_bytes)?;
    let expected_bind = compute_swap_bind_digest(&req.request_id, &req.recovery_hints);
    if req.bind_digest != expected_bind {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            "bind_digest does not match canonical swap request payload",
        ));
    }

    // M1B: Cheap local DB pre-validation (tree active/not pruned, anchor root valid, nullifiers
    // unspent) BEFORE running expensive off-lock STARK verification or BFT forwarding!
    let eng_pre = Arc::clone(&state.engine);
    let req_pre = req.clone();
    let pre_res = tokio::task::spawn_blocking(move || eng_pre.pre_validate_swap(&req_pre))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))?;
    if let Err(err) = pre_res {
        if let Some(driver) = &state.bft_driver {
            if matches!(err, FedError::NotFound(_) | FedError::InvalidAnchorRoot(_))
                && driver.maybe_lazy_sync(Duration::from_secs(1)).await > 0
            {
                let eng_re = Arc::clone(&state.engine);
                let req_re = req.clone();
                if let Some(cached) =
                    tokio::task::spawn_blocking(move || eng_re.cached_swap_response(&req_re))
                        .await
                        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??
                {
                    return Ok(Json(cached));
                }
                let eng_re2 = Arc::clone(&state.engine);
                let req_re2 = req.clone();
                tokio::task::spawn_blocking(move || eng_re2.pre_validate_swap(&req_re2))
                    .await
                    .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
            } else {
                return Err(err.into());
            }
        } else {
            return Err(err.into());
        }
    }

    // 2. Parallel off-lock STARK pre-verification on blocking worker pool BEFORE calling `engine.swap`.
    let statement = SwapMeltStatement {
        federation_id: state.engine.federation_id(),
        in_tree_id: req.in_tree_id,
        out_tree_id: req.out_tree_id,
        anchor_root: req.anchor_root,
        nullifiers: req.nullifiers.clone(),
        out_commitments: req.out_commitments.clone(),
        in_lock_hashes: req.in_lock_hashes.clone(),
        melt_amount: 0,
        fee: req.fee,
        bind_digest: req.bind_digest,
    };
    let verifier = Arc::clone(&state.pre_verifier);
    tokio::task::spawn_blocking(move || verifier.verify_swap_melt(&statement, &proof_bytes))
        .await
        .map_err(|e| ApiError::internal(format!("STARK pre-verify join error: {e}")))??;

    // 3. Submit pre-verified request into BFT FederationEngine (or v0.2 DistributedBftDriver).
    if let Some(driver) = &state.bft_driver {
        let outcome = driver.execute_action(BftAction::Swap { req }).await?;
        let BftActionOutcome::SwapResponse(resp) = outcome else {
            return Err(ApiError::internal("unexpected BFT outcome for Swap"));
        };
        return Ok(Json(resp));
    }
    let engine = Arc::clone(&state.engine);
    let resp = tokio::task::spawn_blocking(move || engine.swap(req))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(resp))
}

async fn handle_create_melt_quote<R, V>(
    State(state): State<ApiState<R, V>>,
    connect_info: MaybePeerAddr,
    headers: HeaderMap,
    ApiJson(req): ApiJson<MeltQuoteRequest>,
) -> Result<Json<MeltQuote>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let client_ip = enforce_rate_limit(&state, connect_info, &headers, RateLimitClass::Quote)?;
    let cap_reservation = if state.config.rate_limit.max_active_unpaid_melt_quotes_per_ip > 0 {
        let eng_chk = Arc::clone(&state.engine);
        let rl_chk = Arc::clone(&state.rate_limiter);
        let res = tokio::task::spawn_blocking(move || {
            let now_ts = eng_chk.info().map(|i| i.epoch_timestamp).unwrap_or(0);
            rl_chk.reserve_melt_quote_slot(client_ip, |qid| match eng_chk.get_melt_quote(qid) {
                Ok(q) => q.state == scruple_cash_core::MeltState::Unpaid && now_ts <= q.expiry_unix,
                Err(_) => false,
            })
        })
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))?;
        match res {
            Ok(guard) => guard,
            Err(cap) => {
                return Err(ApiError::rate_limited(format!(
                    "per-IP active unpaid melt quote limit reached ({cap}/{cap}) for {client_ip}; submit or wait for existing quotes to expire"
                )));
            }
        }
    } else {
        None
    };
    let quote = if let Some(driver) = &state.bft_driver {
        let outcome = driver.execute_create_melt_quote(req).await?;
        let BftActionOutcome::MeltQuote(quote) = outcome else {
            return Err(ApiError::internal(
                "unexpected BFT outcome for CreateMeltQuote",
            ));
        };
        quote
    } else {
        let engine = Arc::clone(&state.engine);
        tokio::task::spawn_blocking(move || engine.create_melt_quote(req))
            .await
            .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??
    };
    if let Some(guard) = cap_reservation {
        guard.commit(quote.quote_id.clone());
    }
    Ok(Json(quote))
}

async fn handle_get_melt_quote<R, V>(
    State(state): State<ApiState<R, V>>,
    Path(quote_id): Path<String>,
) -> Result<Json<MeltQuote>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(&state.engine);
    let quote = tokio::task::spawn_blocking(move || engine.get_melt_quote(&quote_id))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(quote))
}

async fn handle_melt<R, V>(
    State(state): State<ApiState<R, V>>,
    connect_info: MaybePeerAddr,
    headers: HeaderMap,
    ApiJson(req): ApiJson<MeltRequest>,
) -> Result<Json<MeltResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    enforce_rate_limit(&state, connect_info, &headers, RateLimitClass::SwapOrMelt)?;

    // 1. Early size-cap & structural check before touching engine state.
    if req.nullifiers.len() < MIN_SWAP_INPUTS || req.nullifiers.len() > MAX_SWAP_INPUTS {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            format!(
                "nullifier count {} out of range {MIN_SWAP_INPUTS}..={MAX_SWAP_INPUTS}",
                req.nullifiers.len()
            ),
        ));
    }
    if req.out_commitments.len() > MAX_SWAP_OUTPUTS {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            format!(
                "out_commitments count {} exceeds max {MAX_SWAP_OUTPUTS}",
                req.out_commitments.len()
            ),
        ));
    }
    if req.in_lock_hashes.len() != req.nullifiers.len() {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            "in_lock_hashes length must equal nullifiers length",
        ));
    }

    // H4: Fast-path idempotency check BEFORE off-lock STARK pre-verify or proposing a BFT epoch!
    let engine_cache = Arc::clone(&state.engine);
    let req_for_cache = req.clone();
    if let Some(cached) =
        tokio::task::spawn_blocking(move || engine_cache.cached_melt_response(&req_for_cache))
            .await
            .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??
    {
        return Ok(Json(cached));
    }

    let proof_bytes =
        decode_and_cap_stark_proof(&req.stark_proof_b64, state.config.max_stark_proof_bytes)?;

    // 2. M1B: Cheap local DB pre-validation BEFORE STARK verification and BEFORE BFT forwarding!
    //    NEVER forward missing or `!= Unpaid` melt quotes, expired quotes, invalid roots, or
    //    spent/pending nullifiers to STARK verification or the BFT leader!
    let eng_pre = Arc::clone(&state.engine);
    let req_pre = req.clone();
    let pre_res = tokio::task::spawn_blocking(move || eng_pre.pre_validate_melt(&req_pre))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))?;
    let quote = match pre_res {
        Ok(q) => q,
        Err(err) => {
            if let Some(driver) = &state.bft_driver {
                if matches!(err, FedError::NotFound(_) | FedError::InvalidAnchorRoot(_))
                    && driver.maybe_lazy_sync(Duration::from_secs(1)).await > 0
                {
                    let eng_re = Arc::clone(&state.engine);
                    let req_re = req.clone();
                    if let Some(cached) =
                        tokio::task::spawn_blocking(move || eng_re.cached_melt_response(&req_re))
                            .await
                            .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??
                    {
                        return Ok(Json(cached));
                    }
                    let eng_re2 = Arc::clone(&state.engine);
                    let req_re2 = req.clone();
                    tokio::task::spawn_blocking(move || eng_re2.pre_validate_melt(&req_re2))
                        .await
                        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??
                } else {
                    return Err(err.into());
                }
            } else {
                return Err(err.into());
            }
        }
    };

    let (addr_ver, addr_hash) = parse_bech32m_for_network(&quote.address, state.engine.network())
        .map_err(|e| {
        ApiError::bad_request(codes::INVALID_REQUEST, format!("quote address: {e}"))
    })?;
    let refund_note_id = req.refund_note_id.unwrap_or([0u8; 32]);
    let refund_lock_hash = req.refund_lock_hash.unwrap_or(BEARER_LOCK_HASH);
    let expected_bind = compute_melt_bind_digest_with_refund(
        &req.request_id,
        &req.quote_id,
        addr_ver,
        &addr_hash,
        quote.amount_grains,
        &refund_note_id,
        &refund_lock_hash,
        &req.recovery_hints,
        req.refund_recovery_hint.as_ref(),
    );
    if req.bind_digest != expected_bind {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            "bind_digest does not match canonical melt request payload",
        ));
    }
    let melt_amount = quote
        .amount_grains
        .checked_add(quote.fee_reserve_grains)
        .ok_or_else(|| ApiError::bad_request(codes::INVALID_REQUEST, "melt_amount overflow"))?;

    let statement = SwapMeltStatement {
        federation_id: state.engine.federation_id(),
        in_tree_id: req.in_tree_id,
        out_tree_id: req.out_tree_id,
        anchor_root: req.anchor_root,
        nullifiers: req.nullifiers.clone(),
        out_commitments: req.out_commitments.clone(),
        in_lock_hashes: req.in_lock_hashes.clone(),
        melt_amount,
        fee: req.fee,
        bind_digest: req.bind_digest,
    };
    let verifier = Arc::clone(&state.pre_verifier);
    tokio::task::spawn_blocking(move || verifier.verify_swap_melt(&statement, &proof_bytes))
        .await
        .map_err(|e| ApiError::internal(format!("STARK pre-verify join error: {e}")))??;

    // 3. Commit via BFT FederationEngine (or v0.2 DistributedBftDriver).
    if let Some(driver) = &state.bft_driver {
        let outcome = driver.execute_action(BftAction::Melt { req }).await?;
        let BftActionOutcome::MeltResponse(resp) = outcome else {
            return Err(ApiError::internal("unexpected BFT outcome for Melt"));
        };
        return Ok(Json(resp));
    }
    let engine = Arc::clone(&state.engine);
    let resp = tokio::task::spawn_blocking(move || engine.melt(req))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(resp))
}

async fn handle_checkstate<R, V>(
    State(state): State<ApiState<R, V>>,
    connect_info: MaybePeerAddr,
    headers: HeaderMap,
    ApiJson(req): ApiJson<CheckStateRequest>,
) -> Result<Json<CheckStateResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    enforce_rate_limit(
        &state,
        connect_info,
        &headers,
        RateLimitClass::RestoreOrCheck,
    )?;
    let engine = Arc::clone(&state.engine);
    let resp = tokio::task::spawn_blocking(move || engine.check_state(req))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(resp))
}

async fn handle_restore<R, V>(
    State(state): State<ApiState<R, V>>,
    connect_info: MaybePeerAddr,
    headers: HeaderMap,
    ApiJson(req): ApiJson<RestoreRequest>,
) -> Result<Json<RestoreResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    enforce_rate_limit(
        &state,
        connect_info,
        &headers,
        RateLimitClass::RestoreOrCheck,
    )?;
    let engine = Arc::clone(&state.engine);
    let resp = tokio::task::spawn_blocking(move || engine.restore(req))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(resp))
}
