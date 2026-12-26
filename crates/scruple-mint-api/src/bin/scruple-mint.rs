//! `scruple-mint` — SIP-0002 Post-Quantum Federated eCash Mint Gateway Daemon & Admin CLI.

use std::fs;
use std::io::{self, BufRead};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use tokio::net::TcpListener;
use tokio::sync::watch;
use zeroize::Zeroizing;

use scruple_cash_core::{
    min_bft_threshold, validate_federation_quorum, CustodyMode, Hash32, Network,
};
use scruple_mint_api::{
    assemble_federation_dir, build_peer_router, build_router, build_router_with_peers,
    combine_governance_bundles_dir, combine_refill_offline, export_distributed_cold_refill_dir,
    finalize_and_broadcast_refill, init_federation_dir, init_guardian_dir, inspect_refill_input,
    load_federation_auto, load_federation_engine, load_federation_file_config, serve_listener,
    sign_governance_action_dir, sign_refill_offline, spawn_background_tasks,
    spawn_distributed_background_tasks, submit_governance_bundle_dir, ApiConfig, ApiState,
    AssembleFederationParams, BackgroundTaskConfig, DistributedBftDriver, InitFederationOutput,
    InitFederationParams, InitGuardianParams, IpCidr, PolicyOverrides, RefillCheck,
    RefillInspection, RefillOutputRole, DEFAULT_COLD_SIGN_MAX_SCAN_INDEX,
    DEFAULT_EXPLORER_BASE_URL, FEDERATION_CONFIG_FILE, STATE_DB_FILE,
};
use scruple_mint_fed::{
    FedStorage, FederationEngine, GovernanceActionSpec, GovernanceBundle, HttpScrupleL1Rpc,
    RpcCookieSource, ScrupleCashZkVerifier, DEFAULT_BFT_LOG_MIN_KEEP_EPOCHS,
    DEFAULT_BFT_LOG_RETENTION_SECS, DEFAULT_COLD_HD_COUNT, DEFAULT_HOT_HD_COUNT,
    DEFAULT_SWAP_IDEMPOTENCY_RETENTION_SECS,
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

#[derive(Debug, Args)]
struct RetentionArgs {
    /// Rolling retention window in seconds for `BFT_LOG_TABLE` catch-up entries (default 7 days;
    /// pass `0` to disable pruning on an archive guardian).
    #[arg(long, default_value_t = DEFAULT_BFT_LOG_RETENTION_SECS)]
    bft_log_retention_secs: u64,
    /// Minimum number of most-recent `BFT_LOG_TABLE` epochs always retained regardless of age.
    #[arg(long, default_value_t = DEFAULT_BFT_LOG_MIN_KEEP_EPOCHS)]
    bft_log_min_keep_epochs: u64,
    /// Retention window in seconds for `SWAP_IDEMPOTENCY_TABLE` receipts (default 14 days;
    /// pass `0` to disable idempotency pruning).
    #[arg(long, default_value_t = DEFAULT_SWAP_IDEMPOTENCY_RETENTION_SECS)]
    swap_idempotency_retention_secs: u64,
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
        /// Required L1 block confirmations before crediting deposits (defaults to 6 Mainnet/Testnet, 2 Devnet).
        #[arg(long)]
        standard_confirmations: Option<u64>,
        /// Optional soft cap on total federation deposits / liabilities in grains (omit for unlimited).
        #[arg(long)]
        max_total_deposits: Option<u64>,
        /// Disable Lightning-compatible SHA-256 HTLC locks (tag 0x03) in the generated
        /// federation.json (fresh federations default to enabling 0x03).
        #[arg(long, default_value_t = false)]
        disable_sha256_htlc: bool,
        /// Replace an existing federation in the data directory with a new one.
        /// Old files move to a replaced-<unix time>/ folder in the data directory, and a
        /// federation that has been started is never replaced.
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
        /// Replace an existing guardian key, federation or --public-out file.
        /// Old files move to a replaced-<unix time>/ folder in the data directory, and a
        /// federation that has been started is never replaced.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Step 2 of v0.2 multi-server ceremony: assemble federation.json from all N guardians' public
    /// bundles and this server's local_guardian_key.json (enforces 3M > 2N quorum safety).
    AssembleFederation {
        /// Paths to all N guardians' GuardianPublicBundle JSON files.
        #[arg(long, num_args = 1.., required = true)]
        public_files: Vec<PathBuf>,
        /// Required L1 block confirmations before crediting deposits (defaults to 6 Mainnet/Testnet, 2 Devnet).
        #[arg(long)]
        standard_confirmations: Option<u64>,
        /// Optional soft cap on total federation deposits / liabilities in grains (omit for unlimited).
        #[arg(long)]
        max_total_deposits: Option<u64>,
        /// Disable Lightning-compatible SHA-256 HTLC locks (tag 0x03) in the generated
        /// federation.json (fresh federations default to enabling 0x03).
        #[arg(long, default_value_t = false)]
        disable_sha256_htlc: bool,
        /// Replace an existing federation.json and database with a fresh assembly.
        /// Old files move to a replaced-<unix time>/ folder in the data directory, and a
        /// federation that has been started is never replaced.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Export an air-gapped Cold Reserve -> Hot Payout Pool refill PartialTx (JSON + xslms1:p: QR).
    /// In distributed mode this is strictly read-only against federation.json + local L1 RPC so it
    /// works while `serve` is running and never mutates local redb or next_batch_seq.
    ExportRefill {
        /// Amount in grains to transfer from Cold Reserve Vault into Hot Payout Pool.
        #[arg(long)]
        amount: u64,
        /// Optional file path to write the full ColdRefillExport JSON.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Optional file path to write the raw PartialTx JSON directly.
        #[arg(long)]
        partial_out: Option<PathBuf>,
        /// Skip calling tick_l1_sync before exporting in single-host mode (ignored in distributed mode).
        #[arg(long, default_value_t = false)]
        skip_sync: bool,
    },
    /// Offline air-gapped Cold Reserve refill signer using a guardian's 64-byte hex Cold master seed
    /// (`cold_master_seed_once_hex` from `init-guardian`). Reads seed from --seed-file,
    /// `SCRUPLE_COLD_SEED_HEX`, or stdin (never CLI argv).
    SignRefill {
        /// Input refill file (ColdRefillExport JSON, PartialTx JSON, or xslms1:p: QR file).
        #[arg(long = "in")]
        input: PathBuf,
        /// Optional output path to write the updated PartialTx JSON (defaults to stdout).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Optional file containing the 64-byte Cold master seed hex (defaults to SCRUPLE_COLD_SEED_HEX or stdin).
        #[arg(long)]
        seed_file: Option<PathBuf>,
        /// The federation's public federation.json (defaults to <data-dir>/federation.json). Required:
        /// the refill is checked against it so it can only pay this federation's own Hot Payout Pool
        /// and Cold Reserve change address.
        #[arg(long)]
        federation: Option<PathBuf>,
        /// Fallback Cold HD derivation scan limit if an input's index is not in federation.json.
        #[arg(long, default_value_t = DEFAULT_COLD_SIGN_MAX_SCAN_INDEX)]
        max_scan_index: u32,
        /// Maximum refill fee in grains (defaults to 500000, built into the binary).
        #[arg(long)]
        max_fee_grains: Option<u64>,
        /// Federation id (64 hex) confirmed at setup. federation.json must describe exactly this
        /// federation or signing is refused. Required with --yes.
        #[arg(long)]
        federation_id: Option<String>,
        /// Sign without the interactive confirmation after printing the refill summary.
        /// Requires --federation-id, since nobody compares the printed federation id by eye.
        #[arg(long, default_value_t = false, requires = "federation_id")]
        yes: bool,
    },
    /// Offline combiner merging partial SQIsign signatures from multiple guardian-signed refill files.
    CombineRefill {
        /// Paths to two or more signed refill PartialTx / ColdRefillExport files.
        #[arg(long, num_args = 1.., required = true)]
        inputs: Vec<PathBuf>,
        /// Optional output path to write the merged PartialTx JSON (defaults to stdout).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Finalize a >= M-signed Cold -> Hot refill PartialTx and broadcast it via local Scruple L1 RPC.
    BroadcastRefill {
        /// Input refill file (PartialTx JSON, ColdRefillExport JSON, or xslms1:p: QR file) with >= M signatures.
        #[arg(long = "in")]
        input: PathBuf,
        /// Verify and finalize without broadcasting to L1 RPC.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// The federation's public federation.json (defaults to <data-dir>/federation.json).
        #[arg(long)]
        federation: Option<PathBuf>,
        /// Maximum refill fee in grains (defaults to 500000, built into the binary).
        #[arg(long)]
        max_fee_grains: Option<u64>,
        /// Federation id (64 hex) the refill must belong to (optional extra check).
        #[arg(long)]
        federation_id: Option<String>,
    },
    /// Out-of-band M-of-N ML-DSA-65 operator governance ceremony (sign -> combine -> submit) for
    /// distributed BFT federations (never exports keys and never opens federation.redb).
    Gov {
        #[command(subcommand)]
        action: GovCommand,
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
        /// Optional header name carrying a shared secret injected by a trusted reverse proxy
        /// (defaults to `x-scruple-proxy-secret` when `--proxy-secret-file` or `SCRUPLE_PROXY_SECRET` is set).
        #[arg(long)]
        proxy_secret_header: Option<String>,
        /// Optional mode-0600 file containing the shared proxy secret required before trusting
        /// forwarded client IP headers (alternatively set `SCRUPLE_PROXY_SECRET` env var).
        #[arg(long)]
        proxy_secret_file: Option<PathBuf>,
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
        /// Disable Lightning-compatible SHA-256 HTLC locks (tag 0x03), overriding
        /// `enable_sha256_htlc: true` in federation.json (advertises only tags [1, 2] in /v1/info
        /// and rejects 0x03 spends before BFT commit).
        #[arg(long, default_value_t = false, conflicts_with = "enable_sha256_htlc")]
        disable_sha256_htlc: bool,
        /// Explicitly enable Lightning-compatible SHA-256 HTLC locks (tag 0x03), overriding
        /// `enable_sha256_htlc: false` (or an omitted legacy field) in federation.json once all
        /// guardians are upgraded.
        #[arg(long, default_value_t = false, conflicts_with = "disable_sha256_htlc")]
        enable_sha256_htlc: bool,
        #[command(flatten)]
        retention: RetentionArgs,
    },
    /// Run offline storage retention pruning and compact `federation.redb` to reclaim freed disk pages.
    CompactDb {
        #[command(flatten)]
        retention: RetentionArgs,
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

#[derive(Debug, Subcommand)]
enum GovCommand {
    /// Step 1: sign a governance action with this server's local ML-DSA-65 key (no redb access).
    Sign {
        /// Operator-agreed unique nonce for this governance certificate (must match across all M signers).
        #[arg(long)]
        nonce: u64,
        /// Maximum BFT epoch_seq at which this certificate may commit (must match across all M signers).
        #[arg(long)]
        max_epoch_seq: u64,
        /// Optional output file path for this guardian's signed GovernanceBundle JSON (defaults to stdout).
        #[arg(long)]
        out: Option<PathBuf>,
        #[command(subcommand)]
        target: GovTarget,
    },
    /// Step 2: combine >= M guardian-signed GovernanceBundle files into one verified certificate (no keys needed).
    Combine {
        /// Paths to guardian-signed GovernanceBundle JSON files.
        #[arg(long, num_args = 1.., required = true)]
        inputs: Vec<PathBuf>,
        /// Optional output file path for the combined GovernanceBundle JSON (defaults to stdout).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Step 3: submit a combined >= M-signed GovernanceBundle through the running guardian's BFT forward path.
    Submit {
        /// Path to the combined GovernanceBundle JSON file.
        #[arg(long = "in")]
        input: PathBuf,
        /// Optional peer BFT URL override (defaults to this guardian's peer_url in federation.json).
        #[arg(long)]
        peer_url: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum GovTarget {
    /// Reset a tripped Isolated Hot Signer circuit breaker after operator investigation.
    ResetCircuitBreaker,
    /// Resume fast-confirmations after investigating a double-spend or L1 reorg pause.
    ResetFastConfs,
    /// Force immediate active Merkle tree rotation.
    ForceRotateTree,
    /// Prune a retired Merkle tree past its sunset_unix.
    PruneTree {
        /// Retired tree_id to prune.
        #[arg(long)]
        tree_id: u32,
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

fn validate_quorum_with_hint(
    custody_mode: CustodyMode,
    m: u8,
    n: u8,
    context: &str,
) -> Result<(), String> {
    validate_federation_quorum(custody_mode, m, n).map_err(|err| {
        if let Some(min_m) = min_bft_threshold(n) {
            format!("{err} ({context}, use --threshold >= {min_m})")
        } else {
            err.to_string()
        }
    })
}

fn resolve_quorum(
    mode: CliMode,
    threshold: Option<u8>,
    guardians: Option<u8>,
) -> Result<(u8, u8), String> {
    let (m, n) = match mode {
        CliMode::Single => (threshold.unwrap_or(1), guardians.unwrap_or(1)),
        CliMode::Federated => {
            let n = guardians.unwrap_or(4);
            let m = threshold.unwrap_or_else(|| min_bft_threshold(n).unwrap_or(n));
            (m, n)
        }
    };
    validate_quorum_with_hint(
        mode.into(),
        m,
        n,
        &format!("for --mode {mode:?} with --guardians {n}"),
    )?;
    Ok((m, n))
}

fn print_json<T: serde::Serialize>(val: &T) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(val).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn parse_hash32_hex(raw: &str, label: &str) -> Result<Hash32, String> {
    let bytes = hex::decode(raw.trim()).map_err(|e| format!("invalid {label} hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be 32 bytes (64 hex chars)"))
}

/// Resolve the federation's public `federation.json` for refill checks: `--federation` if given,
/// otherwise `<data-dir>/federation.json`.
fn resolve_federation_json(
    cli: &Cli,
    federation: Option<&PathBuf>,
    cmd_name: &str,
) -> Result<PathBuf, String> {
    let path = federation
        .cloned()
        .unwrap_or_else(|| cli.data_dir.join(FEDERATION_CONFIG_FILE));
    if !path.exists() {
        return Err(format!(
            "{cmd_name} needs the federation's public federation.json to check where the refill pays, but {} does not exist; copy it to this machine and pass --federation <path>",
            path.display()
        ));
    }
    Ok(path)
}

fn format_grains_xsl(grains: u64) -> String {
    format!(
        "{} grains ({}.{:08} XSL)",
        grains,
        grains / 100_000_000,
        grains % 100_000_000
    )
}

/// Print a checked Cold refill so the operator can confirm it before signing.
fn print_refill_inspection(ins: &RefillInspection) {
    eprintln!("Cold refill {} on {}", ins.txid, ins.network);
    eprintln!("  Federation ID: {}", ins.federation_id);
    eprintln!("  Check that this matches the federation ID every operator confirmed at setup.");
    eprintln!("  Spends from the Cold Reserve:");
    for i in &ins.inputs {
        eprintln!(
            "    {} (cold index {}): {}",
            i.address,
            i.cold_derivation_index,
            format_grains_xsl(i.amount_grains)
        );
    }
    eprintln!("  Pays:");
    for o in &ins.outputs {
        let role = match o.role {
            RefillOutputRole::HotPayoutPool => "Hot Payout Pool",
            RefillOutputRole::ColdReserveChange => "Cold Reserve change",
        };
        eprintln!(
            "    {} ({role}): {}",
            o.address,
            format_grains_xsl(o.amount_grains)
        );
    }
    eprintln!(
        "  Fee: {} (limit {})",
        format_grains_xsl(ins.fee_grains),
        format_grains_xsl(ins.max_fee_grains)
    );
}

/// Ask for confirmation on the controlling terminal rather than stdin, which may be carrying
/// the cold seed. Without a terminal, the operator must pass `--yes` explicitly.
fn confirm_on_terminal(question: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        let tty = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|_| {
                "no terminal available to confirm; review the summary above and pass --federation-id <hex> --yes to sign"
                    .to_string()
            })?;
        let mut writer = &tty;
        write!(writer, "{question} Type 'yes' to continue: ")
            .and_then(|_| writer.flush())
            .map_err(|e| format!("failed to write confirmation prompt: {e}"))?;
        let mut answer = String::new();
        io::BufReader::new(&tty)
            .read_line(&mut answer)
            .map_err(|e| format!("failed to read confirmation: {e}"))?;
        if answer.trim() == "yes" {
            Ok(())
        } else {
            Err("not confirmed; nothing was signed".into())
        }
    }
    #[cfg(not(unix))]
    {
        let _ = question;
        Err("interactive confirmation is not supported on this platform; review the summary above and pass --federation-id <hex> --yes to sign".into())
    }
}

fn read_cold_seed_hex(seed_file: Option<&PathBuf>) -> Result<Zeroizing<String>, String> {
    if let Some(path) = seed_file {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("failed to read --seed-file {}: {e}", path.display()))?;
        return Ok(Zeroizing::new(content));
    }
    if let Ok(env_val) = std::env::var("SCRUPLE_COLD_SEED_HEX") {
        if !env_val.trim().is_empty() {
            return Ok(Zeroizing::new(env_val));
        }
    }
    eprint!("Enter 64-byte Cold master seed hex (128 hex chars): ");
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("failed to read cold seed from stdin: {e}"))?;
    Ok(Zeroizing::new(line))
}

#[allow(clippy::too_many_arguments)]
fn init_federation_from_cli(
    cli: &Cli,
    network: Network,
    base_url: String,
    cold_pool_size: u32,
    standard_confirmations: Option<u64>,
    max_total_deposits_grains: Option<u64>,
    enable_sha256_htlc: bool,
    force: bool,
) -> Result<InitFederationOutput, String> {
    let (threshold, guardians_total) = resolve_quorum(cli.mode, cli.threshold, cli.guardians)?;
    init_federation_dir(
        &cli.data_dir,
        InitFederationParams {
            network,
            mode: cli.mode.into(),
            threshold,
            guardians_total,
            base_url,
            hot_pool_cap_grains: cli.hot_cap.unwrap_or(DEFAULT_HOT_CAP_GRAINS),
            hot_hourly_rate_limit_grains: cli.hourly_limit.unwrap_or(DEFAULT_HOURLY_LIMIT_GRAINS),
            hot_daily_rate_limit_grains: cli.daily_limit.unwrap_or(DEFAULT_DAILY_LIMIT_GRAINS),
            standard_confirmations,
            max_total_deposits_grains,
            cold_pool_size,
            enable_sha256_htlc,
            force,
        },
    )
    .map_err(|e| e.to_string())
}

fn load_local_mutable_engine(
    cli: &Cli,
    network: Network,
    rpc_url: String,
    rpc_cookie: RpcCookieSource,
    cmd_name: &str,
    bft_action: &str,
) -> Result<FederationEngine<HttpScrupleL1Rpc, ScrupleCashZkVerifier>, String> {
    let rpc = HttpScrupleL1Rpc::with_cookie_source(rpc_url, rpc_cookie);
    let loaded =
        load_federation_auto(&cli.data_dir, rpc, Some(network), None).map_err(|e| e.to_string())?;
    if loaded.distributed {
        return Err(format!(
            "{cmd_name} cannot mutate local redb directly in distributed BFT mode; execute BftAction::{bft_action} via `scruple-mint gov sign`, `scruple-mint gov combine`, and `scruple-mint gov submit`"
        ));
    }
    Ok(loaded.engine)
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
    let rpc_cookie = RpcCookieSource::parse(cli.rpc_cookie.as_deref());

    match &cli.command {
        Commands::InitFederation {
            public_url,
            cold_pool_size,
            standard_confirmations,
            max_total_deposits,
            disable_sha256_htlc,
            force,
        } => {
            let base_url = public_url
                .clone()
                .unwrap_or_else(|| format!("http://{}", cli.bind));
            let output = init_federation_from_cli(
                &cli,
                network,
                base_url,
                *cold_pool_size,
                *standard_confirmations,
                *max_total_deposits,
                !*disable_sha256_htlc,
                *force,
            )?;
            print_json(&output)?;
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
            print_json(&output)?;
            eprintln!(
                "NOTE: Back up cold_master_seed_once_hex offline immediately; your Cold Reserve private seed was NOT written to {}.",
                cli.data_dir.display()
            );
            Ok(())
        }
        Commands::AssembleFederation {
            public_files,
            standard_confirmations,
            max_total_deposits,
            disable_sha256_htlc,
            force,
        } => {
            let n = u8::try_from(public_files.len())
                .map_err(|_| "too many public_files (max 15 guardians)".to_string())?;
            let threshold = cli
                .threshold
                .unwrap_or_else(|| min_bft_threshold(n).unwrap_or(n));
            validate_quorum_with_hint(
                CustodyMode::FederatedXsl2Tiered,
                threshold,
                n,
                &format!("for {n} guardians in distributed mode"),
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
                    standard_confirmations: *standard_confirmations,
                    max_total_deposits_grains: *max_total_deposits,
                    enable_sha256_htlc: !*disable_sha256_htlc,
                    force: *force,
                },
            )
            .map_err(|e| e.to_string())?;
            print_json(&output)?;
            eprintln!(
                "Verify federation_id {} and policy_fingerprint {} out-of-band across all {} guardian operators before starting `scruple-mint serve`.",
                output.federation_id, output.policy_fingerprint, output.guardians_total
            );
            Ok(())
        }
        Commands::ExportRefill {
            amount,
            out,
            partial_out,
            skip_sync,
        } => {
            let rpc = HttpScrupleL1Rpc::with_cookie_source(rpc_url, rpc_cookie);
            let file_cfg = load_federation_file_config(&cli.data_dir).map_err(|e| e.to_string())?;
            let export = if file_cfg.distributed {
                // Strictly read-only in distributed mode: never opens federation.redb and never
                // mutates local next_batch_seq or VAULT_UTXOS_TABLE outside BFT consensus.
                export_distributed_cold_refill_dir(&cli.data_dir, &rpc, Some(network), *amount)
                    .map_err(|e| e.to_string())?
            } else {
                let engine = load_federation_engine(&cli.data_dir, rpc, Some(network), None)
                    .map_err(|e| e.to_string())?;
                if !*skip_sync {
                    if let Err(e) = engine.tick_l1_sync() {
                        eprintln!("warning: tick_l1_sync failed before export-refill: {e}");
                    }
                }
                engine
                    .export_cold_refill(*amount)
                    .map_err(|e| e.to_string())?
            };
            let json = serde_json::to_string_pretty(&export).map_err(|e| e.to_string())?;
            if let Some(partial_path) = partial_out {
                fs::write(partial_path, &export.partial_tx_json).map_err(|e| e.to_string())?;
                eprintln!("wrote raw PartialTx JSON to {}", partial_path.display());
            }
            if let Some(out_path) = out {
                fs::write(out_path, &json).map_err(|e| e.to_string())?;
                println!("wrote refill export to {}", out_path.display());
                println!("xslms_qr: {}", export.xslms_qr);
            } else {
                println!("{json}");
            }
            Ok(())
        }
        Commands::SignRefill {
            input,
            out,
            seed_file,
            federation,
            max_scan_index,
            max_fee_grains,
            federation_id,
            yes,
        } => {
            let raw_input = fs::read_to_string(input)
                .map_err(|e| format!("failed to read {}: {e}", input.display()))?;
            let fed_path = resolve_federation_json(&cli, federation.as_ref(), "sign-refill")?;
            let check = RefillCheck {
                federation_json_path: &fed_path,
                expected_federation_id: federation_id
                    .as_deref()
                    .map(|raw| parse_hash32_hex(raw, "federation_id"))
                    .transpose()?,
                max_fee_grains: *max_fee_grains,
            };
            // Check and show the refill BEFORE the cold seed is read, so an operator never
            // enters the seed for a transaction they have not seen.
            let inspection = inspect_refill_input(&raw_input, &check).map_err(|e| e.to_string())?;
            print_refill_inspection(&inspection);
            if !*yes {
                confirm_on_terminal("Sign this Cold refill with your Cold master seed?")?;
            }
            let seed_hex = read_cold_seed_hex(seed_file.as_ref())?;
            let signed = sign_refill_offline(&raw_input, &seed_hex, &check, *max_scan_index)
                .map_err(|e| e.to_string())?;
            let out_json =
                serde_json::to_string_pretty(&signed.partial_tx).map_err(|e| e.to_string())?;
            if let Some(out_path) = out {
                fs::write(out_path, &out_json).map_err(|e| e.to_string())?;
                eprintln!(
                    "Signed Cold refill txid {} (+{} sig(s) across {} descriptor(s), ready={}) -> {}",
                    signed.txid,
                    signed.added_signatures,
                    signed.matched_descriptors,
                    signed.ready_to_finalize,
                    out_path.display()
                );
                for p in &signed.progress {
                    eprintln!(
                        "  {}: {}/{} signatures",
                        p.addr_hash_hex, p.signatures, p.threshold
                    );
                }
            } else {
                println!("{out_json}");
            }
            Ok(())
        }
        Commands::CombineRefill { inputs, out } => {
            let mut raws = Vec::with_capacity(inputs.len());
            for path in inputs {
                raws.push(
                    fs::read_to_string(path)
                        .map_err(|e| format!("failed to read {}: {e}", path.display()))?,
                );
            }
            let combined = combine_refill_offline(&raws).map_err(|e| e.to_string())?;
            let out_json =
                serde_json::to_string_pretty(&combined.partial_tx).map_err(|e| e.to_string())?;
            if let Some(out_path) = out {
                fs::write(out_path, &out_json).map_err(|e| e.to_string())?;
                eprintln!(
                    "Combined Cold refill txid {} ({} unique sig(s), ready={}) -> {}",
                    combined.txid,
                    combined.merged_signatures,
                    combined.ready_to_finalize,
                    out_path.display()
                );
                for p in &combined.progress {
                    eprintln!(
                        "  {}: {}/{} signatures",
                        p.addr_hash_hex, p.signatures, p.threshold
                    );
                }
            } else {
                println!("{out_json}");
            }
            Ok(())
        }
        Commands::BroadcastRefill {
            input,
            dry_run,
            federation,
            max_fee_grains,
            federation_id,
        } => {
            let raw_input = fs::read_to_string(input)
                .map_err(|e| format!("failed to read {}: {e}", input.display()))?;
            let fed_path = resolve_federation_json(&cli, federation.as_ref(), "broadcast-refill")?;
            let check = RefillCheck {
                federation_json_path: &fed_path,
                expected_federation_id: federation_id
                    .as_deref()
                    .map(|raw| parse_hash32_hex(raw, "federation_id"))
                    .transpose()?,
                max_fee_grains: *max_fee_grains,
            };
            let res = if *dry_run {
                finalize_and_broadcast_refill::<HttpScrupleL1Rpc>(&raw_input, &check, None)
                    .map_err(|e| e.to_string())?
            } else {
                let rpc = HttpScrupleL1Rpc::with_cookie_source(rpc_url, rpc_cookie);
                finalize_and_broadcast_refill(&raw_input, &check, Some(&rpc))
                    .map_err(|e| e.to_string())?
            };
            print_json(&res)
        }
        Commands::Gov { action } => match action {
            GovCommand::Sign {
                nonce,
                max_epoch_seq,
                out,
                target,
            } => {
                let spec = match target {
                    GovTarget::ResetCircuitBreaker => GovernanceActionSpec::ResetCircuitBreaker,
                    GovTarget::ResetFastConfs => GovernanceActionSpec::ResetFastConfs,
                    GovTarget::ForceRotateTree => GovernanceActionSpec::ForceRotateTree,
                    GovTarget::PruneTree { tree_id } => {
                        GovernanceActionSpec::PruneTree { tree_id: *tree_id }
                    }
                    GovTarget::EnterMigrating {
                        target_fed_id,
                        deadline_unix,
                    } => GovernanceActionSpec::EnterMigrating {
                        target_fed_id: parse_hash32_hex(target_fed_id, "target_fed_id")?,
                        deadline_unix: *deadline_unix,
                    },
                };
                let bundle =
                    sign_governance_action_dir(&cli.data_dir, spec, *nonce, *max_epoch_seq)
                        .map_err(|e| e.to_string())?;
                let json = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
                if let Some(out_path) = out {
                    fs::write(out_path, &json).map_err(|e| e.to_string())?;
                    eprintln!(
                        "Signed {:?} (nonce={}, max_epoch_seq={}) -> {}",
                        bundle.cert.action_kind,
                        bundle.cert.nonce,
                        bundle.cert.max_epoch_seq,
                        out_path.display()
                    );
                } else {
                    println!("{json}");
                }
                Ok(())
            }
            GovCommand::Combine { inputs, out } => {
                let mut bundles = Vec::with_capacity(inputs.len());
                for path in inputs {
                    let raw = fs::read_to_string(path)
                        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
                    let b: GovernanceBundle = serde_json::from_str(&raw).map_err(|e| {
                        format!("invalid GovernanceBundle JSON in {}: {e}", path.display())
                    })?;
                    bundles.push(b);
                }
                let combined = combine_governance_bundles_dir(&cli.data_dir, &bundles)
                    .map_err(|e| e.to_string())?;
                let json = serde_json::to_string_pretty(&combined).map_err(|e| e.to_string())?;
                if let Some(out_path) = out {
                    fs::write(out_path, &json).map_err(|e| e.to_string())?;
                    eprintln!(
                        "Combined {} verified ML-DSA-65 signatures for {:?} (nonce={}, max_epoch_seq={}) -> {}",
                        combined.cert.sigs.len(),
                        combined.cert.action_kind,
                        combined.cert.nonce,
                        combined.cert.max_epoch_seq,
                        out_path.display()
                    );
                } else {
                    println!("{json}");
                }
                Ok(())
            }
            GovCommand::Submit { input, peer_url } => {
                let raw = fs::read_to_string(input)
                    .map_err(|e| format!("failed to read {}: {e}", input.display()))?;
                let bundle: GovernanceBundle = serde_json::from_str(&raw).map_err(|e| {
                    format!("invalid GovernanceBundle JSON in {}: {e}", input.display())
                })?;
                let outcome =
                    submit_governance_bundle_dir(&cli.data_dir, bundle, peer_url.as_deref())
                        .await
                        .map_err(|e| e.to_string())?;
                print_json(&outcome)
            }
        },
        Commands::Status => {
            let rpc = HttpScrupleL1Rpc::with_cookie_source(rpc_url, rpc_cookie);
            let engine = load_federation_engine(&cli.data_dir, rpc, Some(network), None)
                .map_err(|e| e.to_string())?;
            let info = engine.info().map_err(|e| e.to_string())?;
            let solvency = engine.solvency_snapshot().map_err(|e| e.to_string())?;
            let replica = engine.bft_replica_state().map_err(|e| e.to_string())?;
            let (epoch_rows, bft_log_rows, swap_idempotency_rows) =
                engine.storage_table_counts().map_err(|e| e.to_string())?;
            print_json(&serde_json::json!({
                "policy_fingerprint": hex::encode(engine.policy_fingerprint()),
                "bft": {
                    "current_epoch_seq": replica.current_epoch_seq,
                    "current_view": replica.current_view,
                },
                "info": info,
                "solvency": solvency,
                "storage": {
                    "epoch_rows": epoch_rows,
                    "bft_log_rows": bft_log_rows,
                    "swap_idempotency_rows": swap_idempotency_rows,
                },
            }))
        }
        Commands::ResetCircuitBreaker => {
            let engine = load_local_mutable_engine(
                &cli,
                network,
                rpc_url,
                rpc_cookie,
                "reset-circuit-breaker",
                "ResetCircuitBreaker",
            )?;
            engine.reset_circuit_breaker().map_err(|e| e.to_string())?;
            println!("{{\"circuit_breaker_tripped\": false}}");
            Ok(())
        }
        Commands::ResetFastConfs => {
            let engine = load_local_mutable_engine(
                &cli,
                network,
                rpc_url,
                rpc_cookie,
                "reset-fast-confs",
                "ResetFastConfs",
            )?;
            engine
                .reset_fast_confirmations_pause()
                .map_err(|e| e.to_string())?;
            println!("{{\"fast_confirmations_paused\": false}}");
            Ok(())
        }
        Commands::PruneTrees { tree_id } => {
            let engine = load_local_mutable_engine(
                &cli,
                network,
                rpc_url,
                rpc_cookie,
                "prune-trees",
                "PruneTree",
            )?;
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
            print_json(&snapshots)
        }
        Commands::RotateTree { force } => {
            let engine = load_local_mutable_engine(
                &cli,
                network,
                rpc_url,
                rpc_cookie,
                "rotate-tree",
                "RotateTree",
            )?;
            let rotated = engine
                .maybe_rotate_active_tree(*force)
                .map_err(|e| e.to_string())?;
            print_json(&serde_json::json!({ "new_active_tree_id": rotated }))
        }
        Commands::EnterMigrating {
            target_fed_id,
            deadline_unix,
        } => {
            let target = parse_hash32_hex(target_fed_id, "target_fed_id")?;
            let engine = load_local_mutable_engine(
                &cli,
                network,
                rpc_url,
                rpc_cookie,
                "enter-migrating",
                "EnterMigrating",
            )?;
            engine
                .enter_migrating_mode(target, *deadline_unix)
                .map_err(|e| e.to_string())?;
            print_json(&serde_json::json!({
                "status": "MIGRATING",
                "migration_target_fed_id": target_fed_id.trim().to_ascii_lowercase(),
                "migration_deadline_unix": deadline_unix,
            }))
        }
        Commands::CompactDb { retention } => {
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
                        retention.bft_log_retention_secs,
                        retention.bft_log_min_keep_epochs,
                        retention.swap_idempotency_retention_secs,
                        usize::MAX,
                    )
                    .map_err(|e| e.to_string())?
            };
            let compacted = {
                let mut store = FedStorage::open(&db_path).map_err(|e| e.to_string())?;
                store.compact().map_err(|e| e.to_string())?
            };
            let bytes_after = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
            print_json(&serde_json::json!({
                "db_path": db_path.display().to_string(),
                "epochs_pruned": prune_report.epochs_pruned,
                "bft_log_pruned": prune_report.bft_log_pruned,
                "swap_idempotency_pruned": prune_report.swap_idempotency_pruned,
                "compacted": compacted,
                "bytes_before": bytes_before,
                "bytes_after": bytes_after,
            }))
        }
        Commands::Serve {
            l1_sync_interval_secs,
            melt_batch_interval_secs,
            trust_forwarded_for,
            trusted_proxy_hops,
            trusted_proxy_ips,
            client_ip_header,
            proxy_secret_header,
            proxy_secret_file,
            auto_init,
            explorer_url,
            peer_bind,
            allow_public_peer_routes,
            disable_sha256_htlc,
            enable_sha256_htlc,
            retention,
        } => {
            if *auto_init && !cli.data_dir.join(FEDERATION_CONFIG_FILE).exists() {
                let _ = init_federation_from_cli(
                    &cli,
                    network,
                    format!("http://{}", cli.bind),
                    DEFAULT_COLD_HD_COUNT,
                    None,
                    None,
                    !*disable_sha256_htlc,
                    false,
                )?;
            }

            let rpc = HttpScrupleL1Rpc::with_cookie_source(rpc_url.clone(), rpc_cookie);
            let enable_sha256_htlc_override = if *disable_sha256_htlc {
                Some(false)
            } else if *enable_sha256_htlc {
                Some(true)
            } else {
                None
            };
            // H6: Pass `Option<...>` directly so `serve` NEVER overwrites custom limits/flags saved in `federation.json`!
            let overrides = PolicyOverrides {
                hot_pool_cap_grains: cli.hot_cap,
                hot_hourly_rate_limit_grains: cli.hourly_limit,
                hot_daily_rate_limit_grains: cli.daily_limit,
                enable_sha256_htlc: enable_sha256_htlc_override,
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
            let trusted_proxy_secret = if let Some(path) = proxy_secret_file {
                let raw = fs::read_to_string(path).map_err(|e| {
                    format!("failed to read --proxy-secret-file {}: {e}", path.display())
                })?;
                let trimmed = raw.trim().to_string();
                if trimmed.is_empty() {
                    return Err(format!("--proxy-secret-file {} is empty", path.display()));
                }
                Some(trimmed)
            } else {
                std::env::var("SCRUPLE_PROXY_SECRET")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            };
            let normalized_proxy_secret_header = proxy_secret_header
                .as_ref()
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty());
            if (trusted_proxy_secret.is_some() || normalized_proxy_secret_header.is_some())
                && !*trust_forwarded_for
            {
                return Err(
                    "--proxy-secret-file / --proxy-secret-header requires --trust-forwarded-for"
                        .into(),
                );
            }
            if *trust_forwarded_for
                && normalized_client_ip_header.is_none()
                && trusted_proxy_secret.is_none()
                && trusted_proxy_cidrs
                    .iter()
                    .any(|c| c.contains(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)))
            {
                eprintln!(
                    "[scruple-mint] warning: --trust-forwarded-for trusts loopback X-Forwarded-For without --client-ip-header or --proxy-secret-file; ensure no untrusted local forwarder can reach --bind {} (M-01)",
                    cli.bind
                );
            }
            let api_cfg = ApiConfig {
                trust_forwarded_for: *trust_forwarded_for,
                trusted_proxy_hops: (*trusted_proxy_hops).max(1),
                trusted_proxy_cidrs,
                client_ip_header: normalized_client_ip_header,
                trusted_proxy_secret_header: normalized_proxy_secret_header,
                trusted_proxy_secret,
                explorer_base_url: explorer_url.clone(),
                ..ApiConfig::default()
            };

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let bg_cfg = BackgroundTaskConfig {
                l1_sync_interval: Duration::from_secs(*l1_sync_interval_secs),
                melt_batch_interval: Duration::from_secs(*melt_batch_interval_secs),
                bft_log_retention_secs: retention.bft_log_retention_secs,
                bft_log_min_keep_epochs: retention.bft_log_min_keep_epochs,
                swap_idempotency_retention_secs: retention.swap_idempotency_retention_secs,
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
                "[scruple-mint] serving federation {} (policy {}, {network}, {}, enable_sha256_htlc={}, supported_lock_tags={:?}) on http://{bound} (L1 RPC: {rpc_url})",
                hex::encode(engine.federation_id()),
                hex::encode(engine.policy_fingerprint()),
                if loaded.distributed {
                    "distributed-bft"
                } else {
                    "single-host"
                },
                engine.config().enable_sha256_htlc,
                engine.config().supported_lock_tags(),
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

    #[test]
    fn cli_sha256_htlc_flags_parse_cleanly_for_init_assemble_and_serve() {
        let init_default = Cli::try_parse_from(["scruple-mint", "init-federation"]).unwrap();
        assert!(matches!(
            init_default.command,
            Commands::InitFederation {
                disable_sha256_htlc: false,
                ..
            }
        ));

        let init_disabled =
            Cli::try_parse_from(["scruple-mint", "init-federation", "--disable-sha256-htlc"])
                .unwrap();
        assert!(matches!(
            init_disabled.command,
            Commands::InitFederation {
                disable_sha256_htlc: true,
                ..
            }
        ));

        let assemble_default = Cli::try_parse_from([
            "scruple-mint",
            "assemble-federation",
            "--public-files",
            "g1.json",
        ])
        .unwrap();
        assert!(matches!(
            assemble_default.command,
            Commands::AssembleFederation {
                disable_sha256_htlc: false,
                ..
            }
        ));

        let assemble_disabled = Cli::try_parse_from([
            "scruple-mint",
            "assemble-federation",
            "--public-files",
            "g1.json",
            "--disable-sha256-htlc",
        ])
        .unwrap();
        assert!(matches!(
            assemble_disabled.command,
            Commands::AssembleFederation {
                disable_sha256_htlc: true,
                ..
            }
        ));

        let serve_enable =
            Cli::try_parse_from(["scruple-mint", "serve", "--enable-sha256-htlc"]).unwrap();
        assert!(matches!(
            serve_enable.command,
            Commands::Serve {
                enable_sha256_htlc: true,
                disable_sha256_htlc: false,
                ..
            }
        ));

        // Conflicting --enable-sha256-htlc and --disable-sha256-htlc rejected by clap.
        assert!(Cli::try_parse_from([
            "scruple-mint",
            "serve",
            "--enable-sha256-htlc",
            "--disable-sha256-htlc",
        ])
        .is_err());
    }
}
