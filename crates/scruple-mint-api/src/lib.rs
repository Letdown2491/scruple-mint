//! `scruple-mint-api` — 100% pure-Rust Axum HTTP/JSON guardian gateway API and daemon
//! exposing every SIP-0002 §6 endpoint over `Arc<FederationEngine<R, V>>`.

pub mod background;
pub mod bft_driver;
pub mod config;
pub mod error;
pub mod home;
pub mod ops;
pub mod peer_router;
pub mod rate_limit;
pub mod router;

pub use background::{
    spawn_background_tasks, spawn_distributed_background_tasks, BackgroundTaskConfig,
    BackgroundTaskHandles,
};
pub use bft_driver::{
    build_signed_peer_auth_headers, build_signed_peer_auth_headers_from_hash,
    peer_auth_header_digest, peer_body_hash, ClockSampleResponse, CommitRequest,
    DistributedBftDriver, DistributedDepositReport, DistributedMeltReport,
    DistributedSyncTickReport, FinalizeCommitQcRequest, ForwardActionRequest, MeltSigRequest,
    ReplayCache, TxObsRequest, ViewChangeResponse, DEFAULT_CLOCK_MAX_LAG_SECS,
    DEFAULT_DEPOSIT_OBS_TIMEOUT, DEFAULT_FORWARD_TIMEOUT, DEFAULT_LEADER_INACTIVITY_TIMEOUT,
    DEFAULT_LOG_SYNC_BATCH, DEFAULT_LOG_SYNC_MAX_BYTES, DEFAULT_PEER_CONNECT_TIMEOUT,
    DEFAULT_PEER_TIMEOUT, DEFAULT_SUB_RPC_TIMEOUT, HEADER_BFT_GUARDIAN_ID, HEADER_BFT_NONCE,
    HEADER_BFT_SIG, HEADER_BFT_TIMESTAMP, PEER_REPLAY_WINDOW_SECS, PEER_TAG_AUTH_HEADER,
    PEER_TAG_FORWARD, PEER_TAG_MELT_SIG_REQ, PEER_TAG_TX_OBS_REQ,
};
pub use config::{
    assemble_federation_dir, init_federation_dir, init_guardian_dir, load_federation_auto,
    load_federation_engine, load_federation_file_config, AssembleFederationOutput,
    AssembleFederationParams, FederationFileConfig, GuardianKeysFile, InitFederationOutput,
    InitFederationParams, InitGuardianOutput, InitGuardianParams, LoadedFederation,
    PolicyOverrides, FEDERATION_CONFIG_FILE, GUARDIAN_KEYS_FILE, LOCAL_GUARDIAN_KEY_FILE,
    STATE_DB_FILE,
};
pub use error::{codes as error_codes, ApiError, ApiJson, ApiPath, ErrorBody};
pub use home::{render_home_page, DEFAULT_EXPLORER_BASE_URL};
pub use ops::{
    combine_governance_bundles_dir, combine_refill_offline, decode_cold_seed_hex,
    export_distributed_cold_refill_dir, finalize_and_broadcast_refill, inspect_refill,
    inspect_refill_input, parse_refill_input, sign_governance_action_dir, sign_refill_offline,
    submit_governance_bundle_dir, RefillBroadcastOutput, RefillCheck, RefillCombineOutput,
    RefillInputSummary, RefillInspection, RefillOutputRole, RefillOutputSummary, RefillSigProgress,
    RefillSignOutput, DEFAULT_COLD_SIGN_MAX_SCAN_INDEX, DEFAULT_MAX_REFILL_FEE_GRAINS,
};
pub use peer_router::{
    build_peer_router, build_peer_router_with_rate_limit, ClockSampleQuery, LogQuery,
    PeerOkResponse, DEFAULT_PEER_MAX_BODY_BYTES, MAX_LOG_PAGE_LIMIT,
};
pub use rate_limit::{BucketPolicy, IpRateLimiter, RateLimitClass, RateLimitConfig};
pub use router::{
    build_router, build_router_with_peers, serve_listener, ApiConfig, ApiState, HealthResponse,
    IpCidr, DEFAULT_MAX_BODY_BYTES, DEFAULT_READ_CACHE_TTL_SECS,
};
