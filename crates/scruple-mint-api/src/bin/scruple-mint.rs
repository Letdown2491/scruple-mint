//! `scruple-mint` — SIP-0002 Post-Quantum Federated eCash Mint Gateway Daemon & Admin CLI.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use tokio::net::TcpListener;
use tokio::sync::watch;

use scruple_cash_core::{
    min_bft_threshold, validate_federation_quorum, CustodyMode, Hash32, Network,
};
use scruple_mint_api::{
    assemble_federation_dir, build_peer_router, build_router, build_router_with_peers,
    init_federation_dir, init_guardian_dir, load_federation_auto, load_federation_engine,
    serve_listener, spawn_background_tasks, spawn_distributed_background_tasks, ApiConfig,
    ApiState, AssembleFederationParams, BackgroundTaskConfig, DistributedBftDriver,
    InitFederationParams, InitGuardianParams, IpCidr, PolicyOverrides, DEFAULT_EXPLORER_BASE_URL,
    FEDERATION_CONFIG_FILE, STATE_DB_FILE,
};
use scruple_mint_fed::{
    FedStorage, HttpScrupleL1Rpc, RpcCookieSource, ScrupleCashZkVerifier,
    DEFAULT_BFT_LOG_MIN_KEEP_EPOCHS, DEFAULT_BFT_LOG_RETENTION_SECS, DEFAULT_COLD_HD_COUNT,
    DEFAULT_HOT_HD_COUNT, DEFAULT_SWAP_IDEMPOTENCY_RETENTION_SECS,
};

const DEFAULT_HOT_CAP_GRAINS: u64 = 50_000_000_000;
const DEFAULT_HOURLY_LIMIT_GRAINS: u64 = 5_000_000_000;
const DEFAULT_DAILY_LIMIT_GRAINS: u64 = 25_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliNetwork {
    Devnet,
    Testnet,
    Mainnet,
}

impl From<CliNetwork> for Network {
    fn from(n: CliNetwork) -> Self {
        match n {
            CliNetwork::Devnet => Network::Devnet,
            CliNetwork::Testnet => Network::Testnet,
            CliNetwork::Mainnet => Network::Mainnet,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliMode {
    Single,
    Federated,
}

impl From<CliMode> for CustodyMode {
    fn from(m: CliMode) -> Self {
        match m {
            CliMode::Single => CustodyMode::SingleNodeDev,
            CliMode::Federated => CustodyMode::FederatedXsl2Tiered,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "scruple-mint",
    version,
    about = "SIP-0002 Post-Quantum Federated Scruple eCash Mint Daemon"
)]
struct Cli {
    /// Scruple L1 network (devnet, testnet, mainnet).
    #[arg(long, value_enum, default_value_t = CliNetwork::Devnet, global = true)]
    network: CliNetwork,

    /// Scruple L1 full-node JSON-RPC URL (e.g. http://127.0.0.1:18332).
    #[arg(long, global = true)]
    rpc_url: Option<String>,

    /// Scruple L1 RPC cookie file path or raw cookie token.
    #[arg(long, global = true)]
    rpc_cookie: Option<String>,

    /// Persistent data directory for federation config, guardian keys, and redb state.
    #[arg(long, default_value = "./scruple-mint-data", global = true)]
    data_dir: PathBuf,

    /// HTTP listen bind address (host:port).
    #[arg(long, default_value = "127.0.0.1:3338", global = true)]
    bind: SocketAddr,

    /// Custody mode: single (1-of-1 dev) or federated (M-of-N Hot/Cold xsl2:).
    #[arg(long, value_enum, default_value_t = CliMode::Single, global = true)]
    mode: CliMode,

    /// Total number of guardians N (<= 15). Defaults to 1 in single mode or 4 in federated mode.
    #[arg(long, global = true)]
    guardians: Option<u8>,

    /// Quorum threshold M (1..=N). Defaults to 1 in single mode or 3 in federated mode.
    #[arg(long, global = true)]
    threshold: Option<u8>,

    /// Hot Payout Pool target cap in grains (defaults to 500 XSL on init/assemble; preserved from federation.json on serve if omitted).
    #[arg(long, global = true)]
    hot_cap: Option<u64>,

    /// Isolated Hot Signer rolling 1-hour outflow limit in grains (defaults to 50 XSL on init/assemble; preserved on serve if omitted).
    #[arg(long, global = true)]
    hourly_limit: Option<u64>,

    /// Isolated Hot Signer rolling 24-hour outflow limit in grains (defaults to 250 XSL on init/assemble; preserved on serve if omitted).
    #[arg(long, global = true)]
    daily_limit: Option<u64>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize a new federation configuration, ML-DSA-65 BFT keys, pre-derived Cold xsl2: pubkeys, and redb database.
    InitFederation {
        /// Public base URL advertised in /v1/info (defaults to http://<bind>).
        #[arg(long)]
        public_url: Option<String>,
        /// Number of pre-derived Cold Reserve deposit pubkey slots to generate.
        #[arg(long, default_value_t = 64)]
        cold_pool_size: u32,
        /// Explicitly allow overwriting an existing federation.json / guardian_keys.json.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Step 1 of v0.2 multi-server ceremony: generate ONLY this single guardian's keys locally
    /// (Cold seed printed once, Hot + ML-DSA saved to local_guardian_key.json mode 0600, public bundle exported).
    InitGuardian {
        /// Unique guardian identifier (0..=14 or 1..=15; must match across all operators).
        #[arg(long)]
        guardian_id: u8,
        /// Human-readable guardian name advertised in /v1/info.
        #[arg(long)]
        name: String,
        /// Public client-facing API URL advertised in /v1/info (e.g. https://g1.example.com).
        #[arg(long)]
        api_url: String,
        /// Private peer-to-peer BFT URL over WireGuard/LAN/Tor (e.g. http://10.0.0.1:4338).
        #[arg(long)]
        peer_url: String,
        /// Output file path for the shareable GuardianPublicBundle JSON.
        #[arg(long)]
        public_out: PathBuf,
        /// Number of pre-derived Cold Reserve deposit pubkey slots to generate.
        #[arg(long, default_value_t = DEFAULT_COLD_HD_COUNT)]
        cold_hd_count: u32,
        /// Number of pre-derived Hot Payout Pool pubkey slots to generate.
        #[arg(long, default_value_t = DEFAULT_HOT_HD_COUNT)]
        hot_hd_count: u32,
        /// Explicitly allow overwriting an existing local_guardian_key.json or --public-out file.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Step 2 of v0.2 multi-server ceremony: assemble federation.json from all N guardians' public
    /// bundles and this server's local_guardian_key.json (enforces 3M > 2N quorum safety).
    AssembleFederation {
        /// Paths to all N guardians' GuardianPublicBundle JSON files.
        #[arg(long, num_args = 1.., required = true)]
        public_files: Vec<PathBuf>,
        /// Explicitly allow overwriting an existing federation.json.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Export an air-gapped Cold Reserve -> Hot Payout Pool refill PartialTx (JSON + xslms1:p: QR).
    ExportRefill {
        /// Amount in grains to transfer from Cold Reserve Vault into Hot Payout Pool.
        #[arg(long)]
        amount: u64,
        /// Optional file path to write the full JSON export.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Skip calling tick_l1_sync before exporting (use cached vault UTXOs only).
        #[arg(long, default_value_t = false)]
        skip_sync: bool,
    },
    /// Start the HTTP/JSON guardian gateway server and background L1 sync / melt batch tasks.
    Serve {
        /// Interval in seconds between background L1 deposit/confirmation sync ticks.
        #[arg(long, default_value_t = 10)]
        l1_sync_interval_secs: u64,
        /// Interval in seconds between background batched L1 melt payout ticks.
        #[arg(long, default_value_t = 120)]
        melt_batch_interval_secs: u64,
        /// Trust proxy-injected client IP headers for per-IP rate limiting (honored ONLY when
        /// the direct TCP peer matches `--trusted-proxy-ips`).
        #[arg(long, default_value_t = false)]
        trust_forwarded_for: bool,
        /// Number of trusted reverse-proxy hops appending to X-Forwarded-For (default 1: rightmost IP).
        #[arg(long, default_value_t = 1)]
        trusted_proxy_hops: usize,
        /// Comma-separated IP/CIDR allowlist of trusted reverse proxies allowed to supply forwarded
        /// client IP headers when `--trust-forwarded-for` is enabled (defaults to loopback).
        #[arg(long, value_delimiter = ',', default_values_t = vec!["127.0.0.0/8".to_string(), "::1/128".to_string()])]
        trusted_proxy_ips: Vec<String>,
        /// Optional single-value proxy-overwritten header for real client IP (e.g.
        /// `cf-connecting-ip` behind Cloudflare Tunnel or `x-real-ip` behind Nginx/Caddy).
        #[arg(long)]
        client_ip_header: Option<String>,
        /// Automatically initialize a fresh data-dir if federation.json does not yet exist.
        #[arg(long, default_value_t = false)]
        auto_init: bool,
        /// Base URL of the Scruple block explorer linked from the mint home page.
        #[arg(long, default_value = DEFAULT_EXPLORER_BASE_URL)]
        explorer_url: String,
        /// Optional dedicated private bind address for `/internal/v1/bft/*` peer-to-peer BFT traffic
        /// (e.g. WireGuard interface `10.10.0.1:4338`). If omitted in distributed mode, peer routes
        /// are mounted alongside public routes on `--bind` (requires loopback `--bind` or `--allow-public-peer-routes`).
        #[arg(long)]
        peer_bind: Option<SocketAddr>,
        /// Explicitly allow mounting `/internal/v1/bft/*` peer routes on a non-loopback `--bind`
        /// when `--peer-bind` is omitted (not recommended; prefer a private WireGuard `--peer-bind`).
        #[arg(long, default_value_t = false)]
        allow_public_peer_routes: bool,
        /// Rolling retention window in seconds for `BFT_LOG_TABLE` catch-up entries (default 7 days;
        /// pass `0` to disable pruning on an archive guardian). Guardians offline longer than
        /// `max(retention_secs, min_keep_epochs)` must restore a recent `federation.redb` backup
        /// or sync from an archive guardian running `--bft-log-retention-secs 0`.
        #[arg(long, default_value_t = DEFAULT_BFT_LOG_RETENTION_SECS)]
        bft_log_retention_secs: u64,
        /// Minimum number of most-recent `BFT_LOG_TABLE` epochs always retained regardless of age.
        #[arg(long, default_value_t = DEFAULT_BFT_LOG_MIN_KEEP_EPOCHS)]
        bft_log_min_keep_epochs: u64,
        /// Retention window in seconds for `SWAP_IDEMPOTENCY_TABLE` receipts (default 14 days;
        /// pass `0` to disable idempotency pruning).
        #[arg(long, default_value_t = DEFAULT_SWAP_IDEMPOTENCY_RETENTION_SECS)]
        swap_idempotency_retention_secs: u64,
    },
    /// Run offline storage retention pruning and compact `federation.redb` to reclaim freed disk pages.
    CompactDb {
        /// Rolling retention window in seconds for `BFT_LOG_TABLE` (`0` to skip BFT log pruning).
        #[arg(long, default_value_t = DEFAULT_BFT_LOG_RETENTION_SECS)]
        bft_log_retention_secs: u64,
        /// Minimum most-recent `BFT_LOG_TABLE` epochs always retained.
        #[arg(long, default_value_t = DEFAULT_BFT_LOG_MIN_KEEP_EPOCHS)]
        bft_log_min_keep_epochs: u64,
        /// Retention window in seconds for `SWAP_IDEMPOTENCY_TABLE` (`0` to skip idempotency pruning).
        #[arg(long, default_value_t = DEFAULT_SWAP_IDEMPOTENCY_RETENTION_SECS)]
        swap_idempotency_retention_secs: u64,
    },
    /// Print local federation info and solvency snapshot from --data-dir.
    Status,
    /// Reset a tripped Isolated Hot Signer circuit breaker after operator investigation.
    ResetCircuitBreaker,
    /// Resume fast-confirmations after investigating a double-spend or L1 reorg pause.
    ResetFastConfs,
    /// Prune retired Merkle trees past their sunset_unix (or a specific --tree-id).
    PruneTrees {
        /// Optional specific retired tree_id to prune; if omitted, prunes all expired retired trees.
        #[arg(long)]
        tree_id: Option<u32>,
    },
    /// Check 75% capacity / max-age rotation trigger (or force immediate tree rotation).
    RotateTree {
        /// Force immediate rotation even if below 75% capacity.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Transition the federation into MIGRATING mode for guardian rotation.
    EnterMigrating {
        /// 64-hex successor federation_id.
        #[arg(long)]
        target_fed_id: String,
        /// Migration grace deadline (Unix timestamp seconds; >= 90 days on Mainnet).
        #[arg(long)]
        deadline_unix: u64,
    },
}

fn resolve_rpc_url(cli: &Cli, network: Network) -> String {
    cli.rpc_url
        .clone()
        .unwrap_or_else(|| format!("http://127.0.0.1:{}", network.params().default_rpc_port))
}

fn resolve_rpc_cookie_source(raw: Option<&str>) -> RpcCookieSource {
    RpcCookieSource::parse(raw)
}

fn resolve_quorum(
    mode: CliMode,
    threshold: Option<u8>,
    guardians: Option<u8>,
) -> Result<(u8, u8), String> {
    let custody_mode: CustodyMode = mode.into();
    let (m, n) = match mode {
        CliMode::Single => (threshold.unwrap_or(1), guardians.unwrap_or(1)),
        CliMode::Federated => {
            let n = guardians.unwrap_or(4);
            let default_m = min_bft_threshold(n).unwrap_or(n);
            let m = threshold.unwrap_or(default_m);
            (m, n)
        }
    };
    validate_federation_quorum(custody_mode, m, n).map_err(|err| {
        if let Some(min_m) = min_bft_threshold(n) {
            format!(
                "{err} (for --mode {:?} with --guardians {n}, use --threshold >= {min_m})",
                mode
            )
        } else {
            err.to_string()
        }
    })?;
    Ok((m, n))
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        eprintln!("error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run(cli: Cli) -> Result<(), String> {
    let network: Network = cli.network.into();
    let rpc_url = resolve_rpc_url(&cli, network);
    let rpc_cookie = resolve_rpc_cookie_source(cli.rpc_cookie.as_deref());

    match &cli.command {
        Commands::InitFederation {
            public_url,
            cold_pool_size,
            force,
        } => {
            let (threshold, guardians_total) =
                resolve_quorum(cli.mode, cli.threshold, cli.guardians)?;
            let base_url = public_url
                .clone()
                .unwrap_or_else(|| format!("http://{}", cli.bind));
            let output = init_federation_dir(
                &cli.data_dir,
                InitFederationParams {
                    network,
                    mode: cli.mode.into(),
                    threshold,
                    guardians_total,
                    base_url,
                    hot_pool_cap_grains: cli.hot_cap.unwrap_or(DEFAULT_HOT_CAP_GRAINS),
                    hot_hourly_rate_limit_grains: cli
                        .hourly_limit
                        .unwrap_or(DEFAULT_HOURLY_LIMIT_GRAINS),
                    hot_daily_rate_limit_grains: cli
                        .daily_limit
                        .unwrap_or(DEFAULT_DAILY_LIMIT_GRAINS),
                    cold_pool_size: *cold_pool_size,
                    force: *force,
                },
            )
            .map_err(|e| e.to_string())?;
            let json = serde_json::to_string_pretty(&output).map_err(|e| e.to_string())?;
            println!("{json}");
            eprintln!(
                "NOTE: Back up cold_master_seeds_once_hex offline immediately; cold private seeds were NOT saved to {}.",
                cli.data_dir.display()
            );
            Ok(())
        }
        Commands::InitGuardian {
            guardian_id,
            name,
            api_url,
            peer_url,
            public_out,
            cold_hd_count,
            hot_hd_count,
            force,
        } => {
            let output = init_guardian_dir(
                &cli.data_dir,
                public_out,
                InitGuardianParams {
                    network,
                    guardian_id: *guardian_id,
                    name: name.clone(),
                    api_url: api_url.clone(),
                    peer_url: peer_url.clone(),
                    cold_hd_count: *cold_hd_count,
                    hot_hd_count: *hot_hd_count,
                    force: *force,
                },
            )
            .map_err(|e| e.to_string())?;
            let json = serde_json::to_string_pretty(&output).map_err(|e| e.to_string())?;
            println!("{json}");
            eprintln!(
                "NOTE: Back up cold_master_seed_once_hex offline immediately; your Cold Reserve private seed was NOT written to {}.",
                cli.data_dir.display()
            );
            Ok(())
        }
        Commands::AssembleFederation {
            public_files,
            force,
        } => {
            let n = u8::try_from(public_files.len())
                .map_err(|_| "too many public_files (max 15 guardians)".to_string())?;
            let threshold = cli
                .threshold
                .unwrap_or_else(|| min_bft_threshold(n).unwrap_or(n));
            validate_federation_quorum(CustodyMode::FederatedXsl2Tiered, threshold, n).map_err(
                |err| {
                    if let Some(min_m) = min_bft_threshold(n) {
                        format!(
                            "{err} (for {n} guardians in distributed mode, use --threshold >= {min_m})"
                        )
                    } else {
                        err.to_string()
                    }
                },
            )?;
            let output = assemble_federation_dir(
                &cli.data_dir,
                public_files,
                AssembleFederationParams {
                    network,
                    threshold,
                    hot_pool_cap_grains: cli.hot_cap.unwrap_or(DEFAULT_HOT_CAP_GRAINS),
                    hot_hourly_rate_limit_grains: cli
                        .hourly_limit
                        .unwrap_or(DEFAULT_HOURLY_LIMIT_GRAINS),
                    hot_daily_rate_limit_grains: cli
                        .daily_limit
                        .unwrap_or(DEFAULT_DAILY_LIMIT_GRAINS),
                    force: *force,
                },
            )
            .map_err(|e| e.to_string())?;
            let json = serde_json::to_string_pretty(&output).map_err(|e| e.to_string())?;
            println!("{json}");
            eprintln!(
                "Verify federation_id {} out-of-band across all {} guardian operators before starting `scruple-mint serve`.",
                output.federation_id, output.guardians_total
            );
            Ok(())
        }
        Commands::ExportRefill {
            amount,
            out,
            skip_sync,
        } => {
            let rpc = HttpScrupleL1Rpc::with_cookie_source(rpc_url, rpc_cookie);
            let engine = load_federation_engine(&cli.data_dir, rpc, Some(network), None)
                .map_err(|e| e.to_string())?;
            if !*skip_sync {
                if let Err(e) = engine.tick_l1_sync() {
                    eprintln!("warning: tick_l1_sync failed before export-refill: {e}");
                }
            }
            let export = engine
                .export_cold_refill(*amount)
                .map_err(|e| e.to_string())?;
            let json = serde_json::to_string_pretty(&export).map_err(|e| e.to_string())?;
            if let Some(out_path) = out {
                fs::write(out_path, &json).map_err(|e| e.to_string())?;
                println!("wrote refill export to {}", out_path.display());
                println!("xslms_qr: {}", export.xslms_qr);
            } else {
                println!("{json}");
            }
            Ok(())
        }
        Commands::Status => {
            let rpc = HttpScrupleL1Rpc::with_cookie_source(rpc_url, rpc_cookie);
            let engine = load_federation_engine(&cli.data_dir, rpc, Some(network), None)
                .map_err(|e| e.to_string())?;
            let info = engine.info().map_err(|e| e.to_string())?;
            let solvency = engine.solvency_snapshot().map_err(|e| e.to_string())?;
            let (epoch_rows, bft_log_rows, swap_idempotency_rows) =
                engine.storage_table_counts().map_err(|e| e.to_string())?;
            let payload = serde_json::json!({
                "info": info,
                "solvency": solvency,
                "storage": {
                    "epoch_rows": epoch_rows,
                    "bft_log_rows": bft_log_rows,
                    "swap_idempotency_rows": swap_idempotency_rows,
                },
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::ResetCircuitBreaker => {
            let rpc = HttpScrupleL1Rpc::with_cookie_source(rpc_url, rpc_cookie);
            let loaded = load_federation_auto(&cli.data_dir, rpc, Some(network), None)
                .map_err(|e| e.to_string())?;
            if loaded.distributed {
                return Err(
                    "reset-circuit-breaker cannot mutate local redb directly in distributed BFT mode; execute BftAction::ResetCircuitBreaker through guardian consensus"
                        .into(),
                );
            }
            loaded
                .engine
                .reset_circuit_breaker()
                .map_err(|e| e.to_string())?;
            println!("{{\"circuit_breaker_tripped\": false}}");
            Ok(())
        }
        Commands::ResetFastConfs => {
            let rpc = HttpScrupleL1Rpc::with_cookie_source(rpc_url, rpc_cookie);
            let loaded = load_federation_auto(&cli.data_dir, rpc, Some(network), None)
                .map_err(|e| e.to_string())?;
            if loaded.distributed {
                return Err(
                    "reset-fast-confs cannot mutate local redb directly in distributed BFT mode; execute BftAction::ResetFastConfs through guardian consensus"
                        .into(),
                );
            }
            loaded
                .engine
                .reset_fast_confirmations_pause()
                .map_err(|e| e.to_string())?;
            println!("{{\"fast_confirmations_paused\": false}}");
            Ok(())
        }
        Commands::PruneTrees { tree_id } => {
            let rpc = HttpScrupleL1Rpc::with_cookie_source(rpc_url, rpc_cookie);
            let loaded = load_federation_auto(&cli.data_dir, rpc, Some(network), None)
                .map_err(|e| e.to_string())?;
            if loaded.distributed {
                return Err(
                    "prune-trees cannot mutate local redb directly in distributed BFT mode; execute BftAction::PruneTree through guardian consensus"
                        .into(),
                );
            }
            let engine = loaded.engine;
            let mut snapshots = Vec::new();
            if let Some(tid) = tree_id {
                snapshots.push(engine.prune_sunset_tree(*tid).map_err(|e| e.to_string())?);
            } else {
                let info = engine.info().map_err(|e| e.to_string())?;
                for rt in info.trees.retired_trees {
                    if info.epoch_timestamp >= rt.sunset_unix {
                        match engine.prune_sunset_tree(rt.tree_id) {
                            Ok(snap) => snapshots.push(snap),
                            Err(e) => eprintln!("warning: tree {} skipped: {e}", rt.tree_id),
                        }
                    }
                }
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&snapshots).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::RotateTree { force } => {
            let rpc = HttpScrupleL1Rpc::with_cookie_source(rpc_url, rpc_cookie);
            let loaded = load_federation_auto(&cli.data_dir, rpc, Some(network), None)
                .map_err(|e| e.to_string())?;
            if loaded.distributed {
                return Err(
                    "rotate-tree cannot mutate local redb directly in distributed BFT mode; execute BftAction::RotateTree through guardian consensus"
                        .into(),
                );
            }
            let rotated = loaded
                .engine
                .maybe_rotate_active_tree(*force)
                .map_err(|e| e.to_string())?;
            let out = serde_json::json!({ "new_active_tree_id": rotated });
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::EnterMigrating {
            target_fed_id,
            deadline_unix,
        } => {
            let raw = hex::decode(target_fed_id.trim())
                .map_err(|e| format!("invalid target_fed_id hex: {e}"))?;
            let target: Hash32 = raw
                .try_into()
                .map_err(|_| "target_fed_id must be 32 bytes (64 hex chars)".to_string())?;
            let rpc = HttpScrupleL1Rpc::with_cookie_source(rpc_url, rpc_cookie);
            let loaded = load_federation_auto(&cli.data_dir, rpc, Some(network), None)
                .map_err(|e| e.to_string())?;
            if loaded.distributed {
                return Err(
                    "enter-migrating cannot mutate local redb directly in distributed BFT mode; execute BftAction::EnterMigrating through guardian consensus"
                        .into(),
                );
            }
            loaded
                .engine
                .enter_migrating_mode(target, *deadline_unix)
                .map_err(|e| e.to_string())?;
            let out = serde_json::json!({
                "status": "MIGRATING",
                "migration_target_fed_id": target_fed_id.trim().to_ascii_lowercase(),
                "migration_deadline_unix": deadline_unix,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::CompactDb {
            bft_log_retention_secs,
            bft_log_min_keep_epochs,
            swap_idempotency_retention_secs,
        } => {
            let db_path = cli.data_dir.join(STATE_DB_FILE);
            if !db_path.exists() {
                return Err(format!("database file not found at {}", db_path.display()));
            }
            let bytes_before = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
            let prune_report = {
                let rpc = HttpScrupleL1Rpc::with_cookie_source(rpc_url, rpc_cookie);
                let loaded = load_federation_auto(&cli.data_dir, rpc, Some(network), None)
                    .map_err(|e| e.to_string())?;
                loaded
                    .engine
                    .prune_storage_maintenance(
                        *bft_log_retention_secs,
                        *bft_log_min_keep_epochs,
                        *swap_idempotency_retention_secs,
                        usize::MAX,
                    )
                    .map_err(|e| e.to_string())?
            };
            let compacted = {
                let mut store = FedStorage::open(&db_path).map_err(|e| e.to_string())?;
                store.compact().map_err(|e| e.to_string())?
            };
            let bytes_after = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
            let out = serde_json::json!({
                "db_path": db_path.display().to_string(),
                "epochs_pruned": prune_report.epochs_pruned,
                "bft_log_pruned": prune_report.bft_log_pruned,
                "swap_idempotency_pruned": prune_report.swap_idempotency_pruned,
                "compacted": compacted,
                "bytes_before": bytes_before,
                "bytes_after": bytes_after,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Commands::Serve {
            l1_sync_interval_secs,
            melt_batch_interval_secs,
            trust_forwarded_for,
            trusted_proxy_hops,
            trusted_proxy_ips,
            client_ip_header,
            auto_init,
            explorer_url,
            peer_bind,
            allow_public_peer_routes,
            bft_log_retention_secs,
            bft_log_min_keep_epochs,
            swap_idempotency_retention_secs,
        } => {
            if *auto_init && !cli.data_dir.join(FEDERATION_CONFIG_FILE).exists() {
                let (threshold, guardians_total) =
                    resolve_quorum(cli.mode, cli.threshold, cli.guardians)?;
                let _ = init_federation_dir(
                    &cli.data_dir,
                    InitFederationParams {
                        network,
                        mode: cli.mode.into(),
                        threshold,
                        guardians_total,
                        base_url: format!("http://{}", cli.bind),
                        hot_pool_cap_grains: cli.hot_cap.unwrap_or(DEFAULT_HOT_CAP_GRAINS),
                        hot_hourly_rate_limit_grains: cli
                            .hourly_limit
                            .unwrap_or(DEFAULT_HOURLY_LIMIT_GRAINS),
                        hot_daily_rate_limit_grains: cli
                            .daily_limit
                            .unwrap_or(DEFAULT_DAILY_LIMIT_GRAINS),
                        cold_pool_size: DEFAULT_COLD_HD_COUNT,
                        force: false,
                    },
                )
                .map_err(|e| e.to_string())?;
            }

            let rpc = HttpScrupleL1Rpc::with_cookie_source(rpc_url.clone(), rpc_cookie);
            // H6: Pass `Option<u64>` directly so `serve` NEVER overwrites custom limits saved in `federation.json`!
            let overrides = PolicyOverrides {
                hot_pool_cap_grains: cli.hot_cap,
                hot_hourly_rate_limit_grains: cli.hourly_limit,
                hot_daily_rate_limit_grains: cli.daily_limit,
            };
            let loaded = load_federation_auto(&cli.data_dir, rpc, Some(network), Some(overrides))
                .map_err(|e| e.to_string())?;

            // C4: Refuse to merge `/internal/v1/bft/*` onto a non-loopback public `--bind`
            // unless the operator explicitly sets `--allow-public-peer-routes`!
            if loaded.distributed
                && peer_bind.is_none()
                && !cli.bind.ip().is_loopback()
                && !*allow_public_peer_routes
            {
                return Err(format!(
                    "refusing to expose `/internal/v1/bft/*` peer routes on non-loopback `--bind {}` without `--peer-bind`; bind peer traffic to a private WireGuard/LAN address with `--peer-bind <IP:PORT>` (or pass `--allow-public-peer-routes` to override)",
                    cli.bind
                ));
            }
            let engine = Arc::new(loaded.engine);

            let normalized_client_ip_header = client_ip_header
                .as_ref()
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty());
            if normalized_client_ip_header.is_some() && !*trust_forwarded_for {
                return Err(
                    "--client-ip-header requires --trust-forwarded-for (refusing to silently ignore --client-ip-header)"
                        .into(),
                );
            }
            let trusted_proxy_cidrs: Vec<IpCidr> = trusted_proxy_ips
                .iter()
                .map(|s| IpCidr::parse(s))
                .collect::<Result<Vec<_>, _>>()?;
            let api_cfg = ApiConfig {
                trust_forwarded_for: *trust_forwarded_for,
                trusted_proxy_hops: (*trusted_proxy_hops).max(1),
                trusted_proxy_cidrs,
                client_ip_header: normalized_client_ip_header,
                explorer_base_url: explorer_url.clone(),
                ..ApiConfig::default()
            };

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let bg_cfg = BackgroundTaskConfig {
                l1_sync_interval: Duration::from_secs(*l1_sync_interval_secs),
                melt_batch_interval: Duration::from_secs(*melt_batch_interval_secs),
                bft_log_retention_secs: *bft_log_retention_secs,
                bft_log_min_keep_epochs: *bft_log_min_keep_epochs,
                swap_idempotency_retention_secs: *swap_idempotency_retention_secs,
                ..BackgroundTaskConfig::default()
            };

            let (router, peer_task, bg) = if loaded.distributed {
                let driver = Arc::new(
                    DistributedBftDriver::new(Arc::clone(&engine), loaded.peer_urls, None)
                        .map_err(|e| e.to_string())?,
                );
                let state = ApiState::<HttpScrupleL1Rpc, ScrupleCashZkVerifier>::new(
                    Arc::clone(&engine),
                    api_cfg,
                )
                .with_bft_driver(Arc::clone(&driver));

                let (public_router, peer_handle) = if let Some(p_addr) = *peer_bind {
                    let peer_listener = TcpListener::bind(p_addr)
                        .await
                        .map_err(|e| format!("failed to bind --peer-bind {p_addr}: {e}"))?;
                    let bound_peer = peer_listener.local_addr().map_err(|e| e.to_string())?;
                    eprintln!(
                        "[scruple-mint] distributed BFT peer RPC listening on http://{bound_peer}"
                    );
                    let peer_router = build_peer_router(Arc::clone(&driver));
                    let peer_rx = shutdown_rx.clone();
                    let handle = tokio::spawn(async move {
                        serve_listener(peer_listener, peer_router, peer_rx).await
                    });
                    (build_router(state), Some(handle))
                } else {
                    (build_router_with_peers(state, true), None)
                };

                let bg = spawn_distributed_background_tasks(
                    Arc::clone(&driver),
                    bg_cfg,
                    shutdown_rx.clone(),
                );
                (public_router, peer_handle, bg)
            } else {
                let state = ApiState::<HttpScrupleL1Rpc, ScrupleCashZkVerifier>::new(
                    Arc::clone(&engine),
                    api_cfg,
                );
                let bg = spawn_background_tasks(Arc::clone(&engine), bg_cfg, shutdown_rx.clone());
                (build_router(state), None, bg)
            };

            let listener = TcpListener::bind(cli.bind)
                .await
                .map_err(|e| format!("failed to bind {}: {e}", cli.bind))?;
            let bound = listener.local_addr().map_err(|e| e.to_string())?;
            eprintln!(
                "[scruple-mint] serving federation {} ({network}, {}) on http://{bound} (L1 RPC: {rpc_url})",
                hex::encode(engine.federation_id()),
                if loaded.distributed {
                    "distributed-bft"
                } else {
                    "single-host"
                }
            );

            let sig_tx = shutdown_tx.clone();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    eprintln!("[scruple-mint] received shutdown signal, draining...");
                    let _ = sig_tx.send(true);
                }
            });

            let serve_res = serve_listener(listener, router, shutdown_rx)
                .await
                .map_err(|e| e.to_string());
            let _ = shutdown_tx.send(true);
            if let Some(handle) = peer_task {
                let _ = handle.await;
            }
            bg.join().await;
            serve_res
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_resolve_quorum_rejects_unsafe_bft_quorums_with_min_threshold_hint() {
        // Explicit unsafe federated quorums (3M <= 2N) must be rejected with minimum safe M hint.
        let err_3_of_5 = resolve_quorum(CliMode::Federated, Some(3), Some(5)).unwrap_err();
        assert!(
            err_3_of_5.contains("3-of-5")
                && err_3_of_5.contains("M=4")
                && err_3_of_5.contains(">= 4"),
            "unexpected error for 3-of-5: {err_3_of_5}"
        );

        for (m, n, expected_min) in [(2, 3, 3), (2, 4, 3), (3, 5, 4), (4, 7, 5), (1, 5, 4)] {
            let err = resolve_quorum(CliMode::Federated, Some(m), Some(n)).unwrap_err();
            assert!(
                err.contains(&format!("M={expected_min}")),
                "expected min threshold hint M={expected_min} for {m}-of-{n}, got: {err}"
            );
        }

        // Mode mismatches rejected.
        assert!(resolve_quorum(CliMode::Single, Some(2), Some(2)).is_err());
        assert!(resolve_quorum(CliMode::Single, Some(1), Some(2)).is_err());
        assert!(resolve_quorum(CliMode::Federated, Some(1), Some(1)).is_err());

        // Safe defaults & explicit safe quorums succeed.
        assert_eq!(resolve_quorum(CliMode::Single, None, None).unwrap(), (1, 1));
        assert_eq!(
            resolve_quorum(CliMode::Federated, None, None).unwrap(),
            (3, 4)
        );
        assert_eq!(
            resolve_quorum(CliMode::Federated, None, Some(5)).unwrap(),
            (4, 5)
        );
        assert_eq!(
            resolve_quorum(CliMode::Federated, Some(4), Some(5)).unwrap(),
            (4, 5)
        );
        assert_eq!(
            resolve_quorum(CliMode::Federated, Some(5), Some(7)).unwrap(),
            (5, 7)
        );
    }
}
