//! Axum HTTP/JSON router exposing every SIP-0002 §6 guardian gateway endpoint backed by
//! `Arc<FederationEngine<R, V>>`, with per-IP token-bucket rate limiting, strict JSON body
//! limits, and parallel off-lock STARK pre-verification via `tokio::task::spawn_blocking`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::request::Parts;
use axum::http::HeaderMap;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex as AsyncMutex};

use scruple_cash_core::{
    compute_melt_bind_digest_with_refund, compute_swap_bind_digest, parse_bech32m_for_network,
    validate_recovery_hint_ciphertext, CheckStateRequest, CheckStateResponse, FederationInfo,
    MeltQuote, MeltQuoteRequest, MeltRequest, MeltResponse, MerklePathResponse, MerkleRootResponse,
    MerkleSubtreeResponse, MintQuote, MintQuoteRequest, MintRequest, MintResponse, RestoreRequest,
    RestoreResponse, SwapRequest, SwapResponse, BEARER_LOCK_HASH, MAX_STARK_PROOF_BYTES,
    MAX_SWAP_INPUTS, MAX_SWAP_OUTPUTS, MIN_SWAP_INPUTS,
};
use scruple_mint_fed::{
    BftAction, BftActionOutcome, FedError, FederationEngine, ScrupleL1Rpc, StarkVerifier,
    SwapMeltStatement, VaultReservesSnapshot,
};

use crate::bft_driver::DistributedBftDriver;
use crate::error::{codes, spawn_blocking_api, spawn_blocking_join, ApiError, ApiJson, ApiPath};
use crate::home::{render_home_page, DEFAULT_EXPLORER_BASE_URL};
use crate::peer_router::build_peer_router;
use crate::rate_limit::{IpRateLimiter, QuoteCapReservation, RateLimitClass, RateLimitConfig};

/// Default hard HTTP JSON request body cap (`256 KiB`, comfortably above a `64 KiB` base64 STARK).
pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024;

/// Default TTL (seconds) for the revision-aware in-memory cache backing `GET /`, `GET /v1/info`,
/// and `GET /v1/reserves`. Any local or BFT DB write invalidates cached entries immediately.
pub const DEFAULT_READ_CACHE_TTL_SECS: u64 = 3;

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
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((ip, p)) => (ip.trim(), Some(p.trim())),
            None => (trimmed, None),
        };
        let network: IpAddr = ip_str
            .parse()
            .map_err(|e| format!("invalid IP {ip_str:?} in CIDR {trimmed:?}: {e}"))?;
        let max_bits = match network {
            IpAddr::V4(_) => 32u8,
            IpAddr::V6(_) => 128u8,
        };
        let prefix_len = match prefix_opt {
            Some(prefix_str) => {
                let len: u8 = prefix_str.parse().map_err(|e| {
                    format!("invalid prefix length {prefix_str:?} in CIDR {trimmed:?}: {e}")
                })?;
                if len > max_bits {
                    return Err(format!(
                        "CIDR prefix length {len} exceeds {max_bits} in {trimmed:?}"
                    ));
                }
                len
            }
            None => max_bits,
        };
        Ok(Self {
            network,
            prefix_len,
        })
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
    /// Optional header name carrying a shared proxy secret (`M-01`) required before trusting
    /// forwarded client IP headers from `trusted_proxy_cidrs` (defaults to `"x-scruple-proxy-secret"`).
    pub trusted_proxy_secret_header: Option<String>,
    /// Optional shared secret value that trusted reverse proxies must present in
    /// `trusted_proxy_secret_header` before `X-Forwarded-For` / `client_ip_header` are honored.
    /// Prevents untrusted local loopback forwarders from spoofing client IPs (`M-01`).
    pub trusted_proxy_secret: Option<String>,
    /// Base URL of the Scruple block explorer linked from the mint home page.
    pub explorer_base_url: String,
    /// TTL for the revision-aware in-memory cache protecting `GET /`, `GET /v1/info`, and
    /// `GET /v1/reserves` from repeated full UTXO scans / L1 RPC amplification (`Duration::ZERO`
    /// disables caching).
    pub read_cache_ttl: Duration,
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
            trusted_proxy_secret_header: None,
            trusted_proxy_secret: None,
            explorer_base_url: DEFAULT_EXPLORER_BASE_URL.to_string(),
            read_cache_ttl: Duration::from_secs(DEFAULT_READ_CACHE_TTL_SECS),
        }
    }
}

struct CachedEntry<T> {
    write_rev: u64,
    cached_at: Instant,
    value: Arc<T>,
    json_bytes: Bytes,
}

struct CachedSnapshot<T> {
    entry: RwLock<Option<CachedEntry<T>>>,
    refresh_lock: AsyncMutex<()>,
}

impl<T: Serialize + Send + Sync + 'static> CachedSnapshot<T> {
    fn new() -> Self {
        Self {
            entry: RwLock::new(None),
            refresh_lock: AsyncMutex::new(()),
        }
    }

    async fn get_or_refresh<F>(
        &self,
        ttl: Duration,
        rev_fn: impl Fn() -> u64,
        compute: F,
    ) -> Result<(Arc<T>, Bytes), ApiError>
    where
        F: FnOnce() -> Result<T, FedError> + Send + 'static,
    {
        if ttl.is_zero() {
            let (val, json) = tokio::task::spawn_blocking(move || {
                let val = compute()?;
                let bytes = serde_json::to_vec(&val)
                    .map_err(|e| FedError::Storage(format!("serialize cached response: {e}")))?;
                Ok::<_, FedError>((val, Bytes::from(bytes)))
            })
            .await
            .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
            return Ok((Arc::new(val), json));
        }

        let cur_rev = rev_fn();
        if let Ok(guard) = self.entry.read() {
            if let Some(cached) = guard.as_ref() {
                if cached.write_rev == cur_rev && cached.cached_at.elapsed() < ttl {
                    return Ok((Arc::clone(&cached.value), cached.json_bytes.clone()));
                }
            }
        }

        // Single-flight refresh prevents thundering herds when TTL expires or state updates.
        let _refresh_guard = self.refresh_lock.lock().await;
        let cur_rev = rev_fn();
        if let Ok(guard) = self.entry.read() {
            if let Some(cached) = guard.as_ref() {
                if cached.write_rev == cur_rev && cached.cached_at.elapsed() < ttl {
                    return Ok((Arc::clone(&cached.value), cached.json_bytes.clone()));
                }
            }
        }

        let rev_before = rev_fn();
        let (val, json) = tokio::task::spawn_blocking(move || {
            let val = compute()?;
            let bytes = serde_json::to_vec(&val)
                .map_err(|e| FedError::Storage(format!("serialize cached response: {e}")))?;
            Ok::<_, FedError>((val, Bytes::from(bytes)))
        })
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
        let arc = Arc::new(val);
        let rev_after = rev_fn();
        if rev_before == rev_after {
            if let Ok(mut guard) = self.entry.write() {
                *guard = Some(CachedEntry {
                    write_rev: rev_before,
                    cached_at: Instant::now(),
                    value: Arc::clone(&arc),
                    json_bytes: json.clone(),
                });
            }
        }
        Ok((arc, json))
    }
}

struct ReadCache {
    info: CachedSnapshot<FederationInfo>,
    reserves: CachedSnapshot<VaultReservesSnapshot>,
}

impl ReadCache {
    fn new() -> Self {
        Self {
            info: CachedSnapshot::new(),
            reserves: CachedSnapshot::new(),
        }
    }
}

/// How forwarded client IPs are extracted when `trust_forwarded_for` is enabled.
///
/// Using an explicit enum guarantees that a configured `Some(_)` header name which fails
/// `HeaderName` validation fails closed to `direct_ip` rather than falling through to
/// `X-Forwarded-For`.
#[derive(Debug, Clone)]
enum ClientIpHeaderMode {
    Xff,
    Custom(Option<HeaderName>),
}

/// Shared Axum router state holding the federation engine, optional v0.2 distributed BFT driver,
/// off-lock STARK verifier, per-IP rate limiter, read snapshot cache, and gateway configuration.
pub struct ApiState<R: ScrupleL1Rpc, V: StarkVerifier> {
    pub engine: Arc<FederationEngine<R, V>>,
    pub bft_driver: Option<Arc<DistributedBftDriver<R, V>>>,
    pub pre_verifier: Arc<V>,
    pub rate_limiter: Arc<IpRateLimiter>,
    read_cache: Arc<ReadCache>,
    pub config: ApiConfig,
    /// Pre-parsed client IP header mode derived once from `config.client_ip_header` to avoid
    /// per-request lowercase `String` allocation on every rate-limited HTTP call.
    client_ip_header_mode: ClientIpHeaderMode,
    /// Pre-parsed proxy shared-secret header name when `config.trusted_proxy_secret` is set.
    proxy_secret_header: Option<HeaderName>,
}

impl<R: ScrupleL1Rpc, V: StarkVerifier> Clone for ApiState<R, V> {
    fn clone(&self) -> Self {
        Self {
            engine: Arc::clone(&self.engine),
            bft_driver: self.bft_driver.as_ref().map(Arc::clone),
            pre_verifier: Arc::clone(&self.pre_verifier),
            rate_limiter: Arc::clone(&self.rate_limiter),
            read_cache: Arc::clone(&self.read_cache),
            config: self.config.clone(),
            client_ip_header_mode: self.client_ip_header_mode.clone(),
            proxy_secret_header: self.proxy_secret_header.clone(),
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
        let client_ip_header_mode = match config.client_ip_header.as_deref() {
            None => ClientIpHeaderMode::Xff,
            Some(raw) => {
                let normalized = raw.trim().to_ascii_lowercase();
                ClientIpHeaderMode::Custom(HeaderName::from_bytes(normalized.as_bytes()).ok())
            }
        };
        let proxy_secret_header = config.trusted_proxy_secret.as_ref().and_then(|_| {
            let raw = config
                .trusted_proxy_secret_header
                .as_deref()
                .unwrap_or("x-scruple-proxy-secret");
            HeaderName::from_bytes(raw.trim().to_ascii_lowercase().as_bytes()).ok()
        });
        Self {
            engine,
            bft_driver: None,
            pre_verifier,
            rate_limiter,
            read_cache: Arc::new(ReadCache::new()),
            config,
            client_ip_header_mode,
            proxy_secret_header,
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
        .fallback(handle_not_found)
        .method_not_allowed_fallback(handle_method_not_allowed)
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

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn proxy_secret_valid(
    headers: &HeaderMap,
    config: &ApiConfig,
    proxy_secret_header: Option<&HeaderName>,
) -> bool {
    let Some(expected) = config.trusted_proxy_secret.as_deref() else {
        return true;
    };
    let Some(hdr_name) = proxy_secret_header else {
        return false;
    };
    let mut values = headers.get_all(hdr_name).iter();
    let Some(first) = values.next() else {
        return false;
    };
    // Reject duplicate proxy-secret headers so an attacker cannot smuggle a second header.
    if values.next().is_some() {
        return false;
    }
    first
        .to_str()
        .ok()
        .is_some_and(|s| constant_time_eq_bytes(s.trim().as_bytes(), expected.as_bytes()))
}

fn extract_client_ip(
    peer_addr: MaybePeerAddr,
    headers: &HeaderMap,
    config: &ApiConfig,
    client_ip_header_mode: &ClientIpHeaderMode,
    proxy_secret_header: Option<&HeaderName>,
) -> IpAddr {
    let direct_ip = peer_addr
        .0
        .map(|s| s.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .to_canonical();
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
    // M-01: When a shared proxy secret is configured, require an exact constant-time match
    // before honoring any forwarded client IP header (blocks loopback forwarder XFF spoofing).
    if !proxy_secret_valid(headers, config, proxy_secret_header) {
        return direct_ip;
    }
    match client_ip_header_mode {
        ClientIpHeaderMode::Custom(Some(hdr_name)) => {
            return headers
                .get_all(hdr_name)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .rev()
                .find_map(|s| s.trim().parse::<IpAddr>().ok())
                .map(|ip| ip.to_canonical())
                .unwrap_or(direct_ip);
        }
        ClientIpHeaderMode::Custom(None) => return direct_ip,
        ClientIpHeaderMode::Xff => {}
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
            return ip.to_canonical();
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
    let ip = extract_client_ip(
        peer_addr,
        headers,
        &state.config,
        &state.client_ip_header_mode,
        state.proxy_secret_header.as_ref(),
    );
    state
        .rate_limiter
        .check_and_consume(ip, class)
        .map_err(|retry_secs| {
            ApiError::rate_limited(format!(
                "rate limit exceeded for {ip}; retry after {retry_secs}s"
            ))
            .with_retry_after(retry_secs)
        })?;
    Ok(ip)
}

fn validate_swap_melt_shape(
    nullifiers: &[[u8; 32]],
    out_commitments: &[[u8; 32]],
    in_lock_hashes: &[[u8; 32]],
) -> Result<(), ApiError> {
    if nullifiers.len() < MIN_SWAP_INPUTS || nullifiers.len() > MAX_SWAP_INPUTS {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            format!(
                "nullifier count {} out of range {MIN_SWAP_INPUTS}..={MAX_SWAP_INPUTS}",
                nullifiers.len()
            ),
        ));
    }
    if out_commitments.len() > MAX_SWAP_OUTPUTS {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            format!(
                "out_commitments count {} exceeds max {MAX_SWAP_OUTPUTS}",
                out_commitments.len()
            ),
        ));
    }
    if in_lock_hashes.len() != nullifiers.len() {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            "in_lock_hashes length must equal nullifiers length",
        ));
    }
    Ok(())
}

async fn pre_verify_stark<R, V>(
    state: &ApiState<R, V>,
    statement: SwapMeltStatement,
    proof_bytes: Vec<u8>,
) -> Result<(), ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let verifier = Arc::clone(&state.pre_verifier);
    tokio::task::spawn_blocking(move || verifier.verify_swap_melt(&statement, &proof_bytes))
        .await
        .map_err(|e| ApiError::internal(format!("STARK pre-verify join error: {e}")))??;
    Ok(())
}

enum PreValidateOutcome<T, C> {
    Ready(T),
    Cached(C),
}

type PreValidateFn<R, V, Req, T> = fn(&FederationEngine<R, V>, &Req) -> Result<T, FedError>;
type CacheLookupFn<R, V, Req, C> = fn(&FederationEngine<R, V>, &Req) -> Result<Option<C>, FedError>;

/// M1B: Cheap local DB pre-validation with debounced lazy peer sync fallback on potentially stale
/// local replica errors, sharing an `Arc<Req>` so 85 KB STARK requests are never cloned.
async fn prevalidate_with_lazy_sync<R, V, Req, T, C>(
    state: &ApiState<R, V>,
    req: &Arc<Req>,
    pre_validate: PreValidateFn<R, V, Req, T>,
    lookup_cache: CacheLookupFn<R, V, Req, C>,
    should_retry: fn(&FedError) -> bool,
) -> Result<PreValidateOutcome<T, C>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
    Req: Send + Sync + 'static,
    T: Send + 'static,
    C: Send + 'static,
{
    let eng_pre = Arc::clone(&state.engine);
    let req_pre = Arc::clone(req);
    match spawn_blocking_join(move || pre_validate(&eng_pre, &req_pre)).await? {
        Ok(val) => Ok(PreValidateOutcome::Ready(val)),
        Err(err) => {
            if let Some(driver) = &state.bft_driver {
                if should_retry(&err) && driver.maybe_lazy_sync(Duration::from_secs(1)).await > 0 {
                    let eng_re = Arc::clone(&state.engine);
                    let req_re = Arc::clone(req);
                    if let Some(cached) =
                        spawn_blocking_api(move || lookup_cache(&eng_re, &req_re)).await?
                    {
                        return Ok(PreValidateOutcome::Cached(cached));
                    }
                    let eng_re2 = Arc::clone(&state.engine);
                    let req_re2 = Arc::clone(req);
                    let val = spawn_blocking_api(move || pre_validate(&eng_re2, &req_re2)).await?;
                    return Ok(PreValidateOutcome::Ready(val));
                }
            }
            Err(err.into())
        }
    }
}

async fn reserve_quote_cap<R, V>(
    state: &ApiState<R, V>,
    client_ip: IpAddr,
    is_mint: bool,
) -> Result<Option<QuoteCapReservation>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let cap_cfg = if is_mint {
        state.config.rate_limit.max_active_unpaid_mint_quotes_per_ip
    } else {
        state.config.rate_limit.max_active_unpaid_melt_quotes_per_ip
    };
    if cap_cfg == 0 {
        return Ok(None);
    }
    let eng_chk = Arc::clone(&state.engine);
    let rl_chk = Arc::clone(&state.rate_limiter);
    let res = spawn_blocking_join(move || {
        let consensus_ts = eng_chk.info().map(|i| i.epoch_timestamp).unwrap_or(0);
        let wall_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // M-02: Prune quotes already expired by either consensus clock OR real wall clock so a
        // lagging consensus clock cannot strand per-IP unpaid quote slots.
        let now_ts = consensus_ts.max(wall_now);
        if is_mint {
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
        } else {
            rl_chk.reserve_melt_quote_slot(client_ip, |qid| match eng_chk.get_melt_quote(qid) {
                Ok(q) => q.state == scruple_cash_core::MeltState::Unpaid && now_ts <= q.expiry_unix,
                Err(_) => false,
            })
        }
    })
    .await?;
    res.map_err(|cap| {
        let (kind, verb) = if is_mint {
            ("mint", "pay")
        } else {
            ("melt", "submit")
        };
        ApiError::rate_limited(format!(
            "per-IP active unpaid {kind} quote limit reached ({cap}/{cap}) for {client_ip}; {verb} or wait for existing quotes to expire"
        ))
        .with_retry_after(60)
    })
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

async fn handle_not_found() -> ApiError {
    ApiError::not_found("route not found")
}

async fn handle_method_not_allowed() -> ApiError {
    ApiError::method_not_allowed("method not allowed")
}

async fn cached_info<R, V>(state: &ApiState<R, V>) -> Result<(Arc<FederationInfo>, Bytes), ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(&state.engine);
    let rev_engine = Arc::clone(&state.engine);
    state
        .read_cache
        .info
        .get_or_refresh(
            state.config.read_cache_ttl,
            move || rev_engine.storage_write_revision(),
            move || engine.info(),
        )
        .await
}

async fn cached_reserves<R, V>(
    state: &ApiState<R, V>,
) -> Result<(Arc<VaultReservesSnapshot>, Bytes), ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(&state.engine);
    let rev_engine = Arc::clone(&state.engine);
    state
        .read_cache
        .reserves
        .get_or_refresh(
            state.config.read_cache_ttl,
            move || rev_engine.storage_write_revision(),
            move || engine.reserves_snapshot(),
        )
        .await
}

async fn handle_home<R, V>(
    State(state): State<ApiState<R, V>>,
    connect_info: MaybePeerAddr,
    headers: HeaderMap,
) -> Result<(HeaderMap, Html<String>), ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    enforce_rate_limit(&state, connect_info, &headers, RateLimitClass::Read)?;
    let (info, _) = cached_info(&state).await?;
    let (reserves, _) = cached_reserves(&state).await?;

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
    connect_info: MaybePeerAddr,
    headers: HeaderMap,
) -> Result<([(HeaderName, HeaderValue); 1], Bytes), ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    enforce_rate_limit(&state, connect_info, &headers, RateLimitClass::Read)?;
    let (_, json_bytes) = cached_info(&state).await?;
    Ok((
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        json_bytes,
    ))
}

async fn handle_reserves<R, V>(
    State(state): State<ApiState<R, V>>,
    connect_info: MaybePeerAddr,
    headers: HeaderMap,
) -> Result<([(HeaderName, HeaderValue); 1], Bytes), ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    enforce_rate_limit(&state, connect_info, &headers, RateLimitClass::Read)?;
    let (_, json_bytes) = cached_reserves(&state).await?;
    Ok((
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        json_bytes,
    ))
}

async fn handle_merkle_root<R, V>(
    State(state): State<ApiState<R, V>>,
    connect_info: MaybePeerAddr,
    headers: HeaderMap,
    ApiPath(tree_id): ApiPath<u32>,
) -> Result<Json<MerkleRootResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    enforce_rate_limit(&state, connect_info, &headers, RateLimitClass::Read)?;
    let engine = Arc::clone(&state.engine);
    let mut resp = spawn_blocking_api(move || engine.merkle_root(tree_id)).await?;

    // Lazily trigger distributed BFT clock bootstrap (`AdvanceClock`) on freshly bootstrapped
    // clusters before Epoch 1 commits so wallets immediately receive `$M$-of-$N$` attestations.
    if let Some(driver) = &state.bft_driver {
        let threshold = usize::from(state.engine.quorum().threshold);
        if resp.epoch_id == 0
            && resp.guardian_sigs.len() < threshold
            && driver.tick_distributed_clock().await.is_ok()
        {
            let eng2 = Arc::clone(&state.engine);
            if let Ok(refreshed) = spawn_blocking_api(move || eng2.merkle_root(tree_id)).await {
                resp = refreshed;
            }
        }
    }

    Ok(Json(resp))
}

async fn handle_merkle_path<R, V>(
    State(state): State<ApiState<R, V>>,
    connect_info: MaybePeerAddr,
    headers: HeaderMap,
    ApiPath((tree_id, leaf_index)): ApiPath<(u32, u32)>,
) -> Result<Json<MerklePathResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    enforce_rate_limit(&state, connect_info, &headers, RateLimitClass::Read)?;
    let engine = Arc::clone(&state.engine);
    Ok(Json(
        spawn_blocking_api(move || engine.merkle_path(tree_id, leaf_index)).await?,
    ))
}

async fn handle_merkle_subtree<R, V>(
    State(state): State<ApiState<R, V>>,
    connect_info: MaybePeerAddr,
    headers: HeaderMap,
    ApiPath((tree_id, bucket_index)): ApiPath<(u32, u32)>,
) -> Result<Json<MerkleSubtreeResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    enforce_rate_limit(&state, connect_info, &headers, RateLimitClass::Read)?;
    let engine = Arc::clone(&state.engine);
    Ok(Json(
        spawn_blocking_api(move || engine.merkle_subtree(tree_id, bucket_index)).await?,
    ))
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
    let cap_reservation = reserve_quote_cap(&state, client_ip, true).await?;
    let quote = if let Some(driver) = &state.bft_driver {
        let BftActionOutcome::MintQuote(quote) = driver.execute_create_mint_quote(&req).await?
        else {
            return Err(ApiError::internal(
                "unexpected BFT outcome for CreateMintQuote",
            ));
        };
        quote
    } else {
        let engine = Arc::clone(&state.engine);
        spawn_blocking_api(move || engine.create_mint_quote(req)).await?
    };
    if let Some(guard) = cap_reservation {
        guard.commit(quote.quote_id.clone());
    }
    Ok(Json(quote))
}

async fn handle_get_mint_quote<R, V>(
    State(state): State<ApiState<R, V>>,
    connect_info: MaybePeerAddr,
    headers: HeaderMap,
    ApiPath(quote_id): ApiPath<String>,
) -> Result<Json<MintQuote>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    enforce_rate_limit(&state, connect_info, &headers, RateLimitClass::Read)?;
    let engine = Arc::clone(&state.engine);
    Ok(Json(
        spawn_blocking_api(move || engine.get_mint_quote(&quote_id)).await?,
    ))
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
    let req = Arc::new(req);

    // H4: Fast-path idempotency check BEFORE proposing a new BFT epoch!
    let eng_cache = Arc::clone(&state.engine);
    let req_cache = Arc::clone(&req);
    if let Some(cached) =
        spawn_blocking_api(move || eng_cache.cached_mint_response(&req_cache)).await?
    {
        return Ok(Json(cached));
    }

    if let Some(driver) = &state.bft_driver {
        if let PreValidateOutcome::Cached(cached) = prevalidate_with_lazy_sync(
            &state,
            &req,
            FederationEngine::pre_validate_mint,
            FederationEngine::cached_mint_response,
            |err| matches!(err, FedError::NotFound(_) | FedError::QuoteNotPaid(_)),
        )
        .await?
        {
            return Ok(Json(cached));
        }

        let req = Arc::try_unwrap(req).unwrap_or_else(|a| (*a).clone());
        let BftActionOutcome::MintResponse(resp) =
            driver.execute_action(BftAction::Mint { req }).await?
        else {
            return Err(ApiError::internal("unexpected BFT outcome for Mint"));
        };
        return Ok(Json(resp));
    }

    let engine = Arc::clone(&state.engine);
    let req = Arc::try_unwrap(req).unwrap_or_else(|a| (*a).clone());
    Ok(Json(spawn_blocking_api(move || engine.mint(req)).await?))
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
    validate_swap_melt_shape(&req.nullifiers, &req.out_commitments, &req.in_lock_hashes)?;
    for hint in &req.recovery_hints {
        validate_recovery_hint_ciphertext(&hint.ciphertext)
            .map_err(|e| ApiError::bad_request(codes::INVALID_REQUEST, e.to_string()))?;
    }
    let req = Arc::new(req);

    // Fast-path idempotency check BEFORE running expensive off-lock STARK verification.
    let eng_cache = Arc::clone(&state.engine);
    let req_cache = Arc::clone(&req);
    if let Some(cached) =
        spawn_blocking_api(move || eng_cache.cached_swap_response(&req_cache)).await?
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

    // M1B: Cheap local DB pre-validation BEFORE off-lock STARK verification or BFT forwarding.
    if let PreValidateOutcome::Cached(cached) = prevalidate_with_lazy_sync(
        &state,
        &req,
        FederationEngine::pre_validate_swap,
        FederationEngine::cached_swap_response,
        |err| matches!(err, FedError::NotFound(_) | FedError::InvalidAnchorRoot(_)),
    )
    .await?
    {
        return Ok(Json(cached));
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
    pre_verify_stark(&state, statement, proof_bytes).await?;

    // 3. Submit pre-verified request into BFT FederationEngine (or v0.2 DistributedBftDriver).
    let req = Arc::try_unwrap(req).unwrap_or_else(|a| (*a).clone());
    if let Some(driver) = &state.bft_driver {
        let BftActionOutcome::SwapResponse(resp) =
            driver.execute_action(BftAction::Swap { req }).await?
        else {
            return Err(ApiError::internal("unexpected BFT outcome for Swap"));
        };
        return Ok(Json(resp));
    }
    let engine = Arc::clone(&state.engine);
    Ok(Json(spawn_blocking_api(move || engine.swap(req)).await?))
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
    let cap_reservation = reserve_quote_cap(&state, client_ip, false).await?;
    let quote = if let Some(driver) = &state.bft_driver {
        let BftActionOutcome::MeltQuote(quote) = driver.execute_create_melt_quote(req).await?
        else {
            return Err(ApiError::internal(
                "unexpected BFT outcome for CreateMeltQuote",
            ));
        };
        quote
    } else {
        let engine = Arc::clone(&state.engine);
        spawn_blocking_api(move || engine.create_melt_quote(req)).await?
    };
    if let Some(guard) = cap_reservation {
        guard.commit(quote.quote_id.clone());
    }
    Ok(Json(quote))
}

async fn handle_get_melt_quote<R, V>(
    State(state): State<ApiState<R, V>>,
    connect_info: MaybePeerAddr,
    headers: HeaderMap,
    ApiPath(quote_id): ApiPath<String>,
) -> Result<Json<MeltQuote>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    enforce_rate_limit(&state, connect_info, &headers, RateLimitClass::Read)?;
    let engine = Arc::clone(&state.engine);
    Ok(Json(
        spawn_blocking_api(move || engine.get_melt_quote(&quote_id)).await?,
    ))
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
    validate_swap_melt_shape(&req.nullifiers, &req.out_commitments, &req.in_lock_hashes)?;
    for hint in &req.recovery_hints {
        validate_recovery_hint_ciphertext(&hint.ciphertext)
            .map_err(|e| ApiError::bad_request(codes::INVALID_REQUEST, e.to_string()))?;
    }
    if let Some(refund_hint) = &req.refund_recovery_hint {
        validate_recovery_hint_ciphertext(&refund_hint.ciphertext)
            .map_err(|e| ApiError::bad_request(codes::INVALID_REQUEST, e.to_string()))?;
    }
    let req = Arc::new(req);

    // H4: Fast-path idempotency check BEFORE off-lock STARK pre-verify or proposing a BFT epoch!
    let eng_cache = Arc::clone(&state.engine);
    let req_cache = Arc::clone(&req);
    if let Some(cached) =
        spawn_blocking_api(move || eng_cache.cached_melt_response(&req_cache)).await?
    {
        return Ok(Json(cached));
    }

    let proof_bytes =
        decode_and_cap_stark_proof(&req.stark_proof_b64, state.config.max_stark_proof_bytes)?;

    // 2. M1B: Cheap local DB pre-validation BEFORE STARK verification and BEFORE BFT forwarding!
    let quote = match prevalidate_with_lazy_sync(
        &state,
        &req,
        FederationEngine::pre_validate_melt,
        FederationEngine::cached_melt_response,
        |err| matches!(err, FedError::NotFound(_) | FedError::InvalidAnchorRoot(_)),
    )
    .await?
    {
        PreValidateOutcome::Ready(q) => q,
        PreValidateOutcome::Cached(cached) => return Ok(Json(cached)),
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
    pre_verify_stark(&state, statement, proof_bytes).await?;

    // 3. Commit via BFT FederationEngine (or v0.2 DistributedBftDriver).
    let req = Arc::try_unwrap(req).unwrap_or_else(|a| (*a).clone());
    if let Some(driver) = &state.bft_driver {
        let BftActionOutcome::MeltResponse(resp) =
            driver.execute_action(BftAction::Melt { req }).await?
        else {
            return Err(ApiError::internal("unexpected BFT outcome for Melt"));
        };
        return Ok(Json(resp));
    }
    let engine = Arc::clone(&state.engine);
    Ok(Json(spawn_blocking_api(move || engine.melt(req)).await?))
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
    Ok(Json(
        spawn_blocking_api(move || engine.check_state(req)).await?,
    ))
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
    Ok(Json(spawn_blocking_api(move || engine.restore(req)).await?))
}
