//! `scruple-cash` — Multi-Federation Post-Quantum Scruple eCash Wallet CLI (SIP-0002).

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use zeroize::Zeroizing;

use scruple_cash_core::{Hash32, MeltSpeed, Network, PK_LEN};
use scruple_cash_wallet::{
    PreparedReceiveBundle, PreparedReceiveReceipt, PreparedReceiveStore, SubSeedSlotStatus, Wallet,
    WalletStore,
};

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
enum CliMeltSpeed {
    Batched,
    Immediate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliHtlcHashType {
    Blake3,
    Sha256,
}

impl From<CliMeltSpeed> for MeltSpeed {
    fn from(s: CliMeltSpeed) -> Self {
        match s {
            CliMeltSpeed::Batched => MeltSpeed::Batched,
            CliMeltSpeed::Immediate => MeltSpeed::Immediate,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "scruple-cash",
    version,
    about = "SIP-0002 100% Post-Quantum Multi-Federation Scruple eCash Wallet CLI"
)]
struct Cli {
    /// Active Scruple network (devnet, testnet, mainnet).
    #[arg(long, value_enum, default_value_t = CliNetwork::Devnet, global = true)]
    network: CliNetwork,

    /// Directory where persisted wallet state and monotonic HD counters are stored.
    #[arg(long, default_value = "./scruple-cash-wallet", global = true)]
    wallet_dir: PathBuf,

    /// Optional passphrase for ChaCha20-Poly1305 encrypted wallet storage.
    #[arg(long, global = true)]
    passphrase: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize a new 24-word BIP-39 multi-federation wallet.
    Init {
        /// Default per-federation soft balance cap in grains (default 100 XSL).
        #[arg(long)]
        soft_cap: Option<u64>,
    },
    /// Initialize a new isolated SIP-0003 sub-seed wallet from an `xslsubA...` envelope.
    InitSubseed {
        /// Portable SIP-0003 `xslsubA...` envelope (prefer --subseed-stdin on shared hosts).
        #[arg(long)]
        subseed: Option<String>,
        /// Read the `xslsubA...` envelope from stdin (recommended to avoid process argv exposure).
        #[arg(long, default_value_t = false)]
        subseed_stdin: bool,
        /// Default per-federation soft balance cap in grains (default 100 XSL).
        #[arg(long)]
        soft_cap: Option<u64>,
    },
    /// Derive a SIP-0003 `xslsubA...` sub-seed provisioning token from this primary wallet.
    DeriveSubseed {
        /// Explicit child slot index (>= 1); records active slot metadata and advances
        /// `next_subseed_index` (refuses retired/compromised slots). Omit to allocate the next
        /// sequential slot.
        #[arg(long)]
        index: Option<u32>,
        /// Optional human-readable label recorded in the primary wallet's slot metadata.
        #[arg(long)]
        label: Option<String>,
        /// Print only the raw `xslsubA...` token to stdout (suitable for piping to `init-subseed --subseed-stdin`).
        #[arg(long, default_value_t = false)]
        raw: bool,
    },
    /// Confirm the starting SIP-0003 slot index (>= 1) on a restored/imported primary wallet before
    /// sequential provisioning (`derive-subseed` without `--index`).
    ConfirmSubseedIndex {
        /// Minimum next sequential SIP-0003 slot index (>= 1) to allocate (monotonic).
        #[arg(long)]
        next_index: u32,
    },
    /// List or update SIP-0003 sub-seed slot metadata on a primary wallet (or show slot info on a sub-seed wallet).
    Subseeds {
        /// Mark a provisioned slot index (>= 1) as RETIRED.
        #[arg(long)]
        retire: Option<u32>,
        /// Mark a provisioned slot index (>= 1) as COMPROMISED.
        #[arg(long)]
        mark_compromised: Option<u32>,
        /// Optional label to record alongside --retire or --mark-compromised.
        #[arg(long)]
        label: Option<String>,
    },
    /// Deterministically restore notes from a 24-word BIP-39 mnemonic across one or more federations.
    Restore {
        /// 24-word English BIP-39 mnemonic phrase.
        #[arg(long)]
        mnemonic: String,
        /// Optional SIP-0003 child slot index (>= 1) to recover as an isolated sub-seed wallet
        /// without persisting the master mnemonic.
        #[arg(long)]
        subseed_index: Option<u32>,
        /// One or more guardian URLs (repeatable or comma-separated).
        #[arg(long, value_delimiter = ',', required = true)]
        federations: Vec<String>,
        /// Consecutive empty HD counters before stopping scan (default 200).
        #[arg(long)]
        gap_limit: Option<u32>,
    },
    /// Restore a SIP-0003 sub-seed wallet from an `xslsubA...` envelope (or from a 24-word
    /// mnemonic + --subseed-index) across one or more federations.
    RestoreSubseed {
        /// Portable SIP-0003 `xslsubA...` envelope (prefer --subseed-stdin on shared hosts).
        #[arg(long)]
        subseed: Option<String>,
        /// Read the `xslsubA...` envelope from stdin.
        #[arg(long, default_value_t = false)]
        subseed_stdin: bool,
        /// Master 24-word BIP-39 mnemonic (requires --subseed-index >= 1; master phrase is NOT persisted).
        #[arg(long)]
        mnemonic: Option<String>,
        /// SIP-0003 child slot index (>= 1) when restoring from --mnemonic.
        #[arg(long)]
        subseed_index: Option<u32>,
        /// One or more guardian URLs (repeatable or comma-separated).
        #[arg(long, value_delimiter = ',', required = true)]
        federations: Vec<String>,
        /// Consecutive empty HD counters before stopping scan (default 200).
        #[arg(long)]
        gap_limit: Option<u32>,
    },
    /// Show balances across all joined federations (or a single federation).
    Balance {
        /// Optional 64-hex federation_id filter.
        #[arg(long)]
        fed_id: Option<String>,
        /// Refresh spent status via padded `/v1/checkstate` before reporting.
        #[arg(long, default_value_t = false)]
        sync: bool,
    },
    /// Join a federation, verifying network, federation_id, and M-of-N ML-DSA-65 root attestation.
    Join {
        /// One or more guardian base URLs for this federation (for automatic failover).
        #[arg(required = true)]
        urls: Vec<String>,
        /// Per-federation soft balance cap in grains.
        #[arg(long)]
        soft_cap: Option<u64>,
    },
    /// Request an L1 xsl2: deposit quote to mint eCash on a federation.
    MintQuote {
        /// 64-hex federation_id.
        #[arg(long)]
        fed_id: String,
        /// Deposit amount in grains (>= 5,000).
        #[arg(long)]
        amount: u64,
    },
    /// Mint eCash notes once a deposit quote is PAID (optionally waiting until PAID).
    Mint {
        /// 64-hex federation_id.
        #[arg(long)]
        fed_id: String,
        /// Deposit quote_id returned by mint-quote.
        #[arg(long)]
        quote_id: String,
        /// Poll until PAID instead of failing immediately if still UNPAID/SEEN_MEMPOOL.
        #[arg(long, default_value_t = false)]
        wait: bool,
        /// Maximum wait time in seconds when --wait is enabled.
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
    },
    /// Send an exact grain amount as a portable scashA... bearer note via STARK /v1/swap.
    Send {
        /// 64-hex federation_id.
        #[arg(long)]
        fed_id: String,
        /// Exact recipient amount in grains (>= 1).
        #[arg(long)]
        amount: u64,
        /// Optional human-readable memo embedded in scashA token.
        #[arg(long, default_value = "")]
        memo: String,
    },
    /// Receive a scashA... token via mandatory swap-on-receipt into a fresh seed-derived note.
    Receive {
        /// Portable scashA... token string.
        token: String,
    },
    /// Prepare a bounded pool (1..=32) of SIP-0002 prepared receive secrets for seedless bearer receive.
    PrepareReceive {
        /// 64-hex federation_id.
        #[arg(long)]
        fed_id: String,
        /// Target number of prepared receive secrets (1..=32, default 8).
        #[arg(long, default_value_t = 8)]
        count: u32,
        /// Optional path to write the bundle JSON (0600 on Unix) instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Seedlessly receive a plain bearer `scashA...` token using a prepared-receive store
    /// (does NOT open or unlock `--wallet-dir`).
    ReceivePrepared {
        /// Directory for the separate prepared-receive store (NEVER share with `--wallet-dir`).
        #[arg(long)]
        prepared_dir: PathBuf,
        /// Optional passphrase encrypting the prepared-receive store.
        #[arg(long)]
        prepared_passphrase: Option<String>,
        /// Optional prepared-receive bundle JSON file to ingest before receiving.
        #[arg(long)]
        bundle_file: Option<PathBuf>,
        /// Optional portable plain-bearer `scashA...` token string to swap-on-receipt.
        token: Option<String>,
        /// Resume any interrupted pre-swap WAL entries in `--prepared-dir`.
        #[arg(long, default_value_t = false)]
        recover_pending: bool,
        /// Optional path to write the resulting receipt JSON (0600 on Unix).
        #[arg(long)]
        out_receipt: Option<PathBuf>,
    },
    /// Cryptographically verify and import prepared-receive receipt(s) into the unlocked wallet.
    ImportPrepared {
        /// Prepared-receive store directory to import pending receipts from (acknowledging on success).
        #[arg(long)]
        prepared_dir: Option<PathBuf>,
        /// Optional passphrase for `--prepared-dir`.
        #[arg(long)]
        prepared_passphrase: Option<String>,
        /// Alternative: path to a single `PreparedReceiveReceipt` JSON file.
        #[arg(long)]
        receipt_file: Option<PathBuf>,
    },
    /// Melt eCash directly to a Scruple L1 Bech32m address (xsl1p.../xsl1z...) via STARK /v1/melt/xsl.
    Melt {
        /// 64-hex federation_id.
        #[arg(long)]
        fed_id: String,
        /// Recipient Bech32m Scruple L1 address matching active --network.
        #[arg(long)]
        address: String,
        /// L1 payout amount in grains (>= 5,000 DUST_FLOOR).
        #[arg(long)]
        amount: u64,
        /// Melt speed tier (batched or immediate).
        #[arg(long, value_enum, default_value_t = CliMeltSpeed::Batched)]
        speed: CliMeltSpeed,
        /// Attach an explicit refund_note_id (Path B) instead of default Path A clean un-spend.
        #[arg(long, default_value_t = false)]
        refund_note: bool,
    },
    /// Poll status of an in-flight L1 melt and reconcile confirmed change or refunded notes.
    MeltStatus {
        /// 64-hex federation_id.
        #[arg(long)]
        fed_id: String,
        /// Melt quote_id.
        #[arg(long)]
        quote_id: String,
    },
    /// Resume and reconcile any interrupted write-ahead sends, melts, receives, or mints.
    RecoverPending,
    /// Migrate unspent notes from retired Merkle trees into the federation's active tree.
    Migrate {
        /// 64-hex federation_id.
        #[arg(long)]
        fed_id: String,
    },
    /// Generate a fresh HTLC invoice (preimage saved in wallet) or lock an HTLC scashA... note
    /// (BLAKE3 tag 0x02 by default, or Lightning-compatible SHA-256 tag 0x03 via --sha256 / --hash-type sha256).
    HtlcCreate {
        /// Generate a receiver HTLC invoice (preimage + htlc_digest + receiver_pk) instead of locking a note.
        #[arg(long, default_value_t = false)]
        invoice: bool,
        /// 64-hex federation_id (required when locking a note, omitted with --invoice).
        #[arg(long)]
        fed_id: Option<String>,
        /// Amount in grains.
        #[arg(long)]
        amount: u64,
        /// 64-hex htlc_digest (BLAKE3 digest or SHA-256 payment hash; required when locking a note).
        #[arg(long)]
        htlc_digest: Option<String>,
        /// 166-hex (83-byte) receiver SQIsign Level 1 public key (required when locking a note).
        #[arg(long)]
        receiver_pk: Option<String>,
        /// Locktime offset in seconds from federation BFT consensus epoch_timestamp.
        #[arg(long, default_value_t = 600)]
        locktime_secs: u64,
        /// HTLC hash algorithm: blake3 (0x02, default) or sha256 (0x03, Lightning-compatible).
        #[arg(long, value_enum, default_value_t = CliHtlcHashType::Blake3)]
        hash_type: CliHtlcHashType,
        /// Shorthand for `--hash-type sha256` (create a Lightning-compatible SHA-256 HTLC note, tag 0x03).
        #[arg(long, default_value_t = false)]
        sha256: bool,
        /// Optional memo embedded in scashA token.
        #[arg(long, default_value = "")]
        memo: String,
    },
    /// Claim a post-quantum BLAKE3 (0x02) or SHA-256 (0x03) HTLC scashA... note by supplying the 32-byte preimage.
    HtlcClaim {
        /// Portable scashA... HTLC token string.
        token: String,
        /// 64-hex 32-byte HTLC preimage.
        #[arg(long)]
        preimage: String,
    },
    /// Refund an expired HTLC (0x02 / 0x03) or P2PK scashA... note after BFT epoch_timestamp >= locktime.
    HtlcRefund {
        /// Portable scashA... HTLC token string.
        token: String,
    },
    /// Check an HTLC (0x02 / 0x03) note's status via privacy-padded `/v1/checkstate` and return its
    /// cryptographically verified 32-byte claim preimage once claimed.
    HtlcPreimage {
        /// Portable scashA... HTLC token string (omit when passing --sent-id).
        token: Option<String>,
        /// Outgoing sent-token outbox ID (alternative to passing a raw token string).
        #[arg(long)]
        sent_id: Option<String>,
    },
    /// Print this wallet's deterministic 83-byte SQIsign Level 1 public key (hex) for P2PK/HTLC locks.
    Pubkey,
}

fn parse_hex_array<const N: usize>(hex_str: &str, label: &str) -> Result<[u8; N], String> {
    let raw = hex::decode(hex_str.trim()).map_err(|e| format!("invalid {label} hex: {e}"))?;
    raw.try_into()
        .map_err(|_| format!("{label} must be exactly {N} bytes ({} hex chars)", N * 2))
}

fn read_subseed_arg(
    subseed: Option<String>,
    subseed_stdin: bool,
) -> Result<Zeroizing<String>, String> {
    match (subseed, subseed_stdin) {
        (Some(tok), false) => Ok(Zeroizing::new(tok)),
        (None, true) => {
            let mut buf = Zeroizing::new(String::new());
            std::io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("failed to read sub-seed token from stdin: {e}"))?;
            // Strip a single trailing line ending added by pipes/echo without loosening
            // SIP-0003 §3.4 rejection of interior or leading whitespace.
            let stripped = buf.strip_suffix('\n').unwrap_or(buf.as_str());
            let stripped = stripped.strip_suffix('\r').unwrap_or(stripped);
            Ok(Zeroizing::new(stripped.to_string()))
        }
        (Some(_), true) => Err("provide either --subseed OR --subseed-stdin (not both)".into()),
        (None, false) => Err("provide --subseed <xslsubA...> or --subseed-stdin".into()),
    }
}

fn write_private_file(path: &std::path::Path, content: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod {}: {e}", path.display()))?;
    }
    file.write_all(content)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("fsync {}: {e}", path.display()))?;
    Ok(())
}

fn print_json<T: serde::Serialize>(val: &T) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(val).map_err(|e| e.to_string())?
    );
    Ok(())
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

    // `receive-prepared` operates strictly without opening or locking `--wallet-dir`!
    if let Commands::ReceivePrepared {
        prepared_dir,
        prepared_passphrase,
        bundle_file,
        token,
        recover_pending,
        out_receipt,
    } = cli.command
    {
        let mut store =
            PreparedReceiveStore::open_or_create(&prepared_dir, network, prepared_passphrase)
                .map_err(|e| e.to_string())?;
        let mut added_secrets = 0usize;
        if let Some(ref bpath) = bundle_file {
            let raw = Zeroizing::new(
                std::fs::read_to_string(bpath)
                    .map_err(|e| format!("failed to read bundle {}: {e}", bpath.display()))?,
            );
            let bundle = PreparedReceiveBundle::from_json(&raw).map_err(|e| e.to_string())?;
            added_secrets = store.store_bundle(bundle).map_err(|e| e.to_string())?;
        }
        if recover_pending {
            let summary = store.recover_pending().await.map_err(|e| e.to_string())?;
            return print_json(&serde_json::json!({
                "added_secrets": added_secrets,
                "recovered_count": summary.recovered_receipts.len(),
                "recovered_receipt_ids": summary.recovered_receipts.iter().map(|r| &r.id).collect::<Vec<_>>(),
                "errors": summary.errors,
            }));
        }
        if let Some(ref tok) = token {
            let receipt = store.receive(tok.trim()).await.map_err(|e| e.to_string())?;
            if let Some(ref rpath) = out_receipt {
                let json = receipt.to_json_zeroizing().map_err(|e| e.to_string())?;
                write_private_file(rpath, json.as_bytes())?;
            }
            return print_json(&serde_json::json!({
                "added_secrets": added_secrets,
                "receipt_id": receipt.id,
                "federation_id": hex::encode(receipt.note.fed_id),
                "tree_id": receipt.note.tree_id,
                "leaf_index": receipt.note.leaf_index,
                "amount_grains": receipt.note.amount,
                "counter": receipt.counter,
                "available_secrets_remaining": store.available_secret_count(&receipt.note.fed_id, Some(receipt.note.tree_id)),
                "receipt_file": out_receipt,
            }));
        }
        return print_json(&serde_json::json!({
            "added_secrets": added_secrets,
            "pending_receipt_count": store.pending_receipts().len(),
        }));
    }

    // Only one process may use a `--wallet-dir` at a time, including apps built on the FFI (#5),
    // so the lock is held until `run` returns.
    let wallet_lock = match WalletStore::try_lock_wallet_dir(&cli.wallet_dir, true) {
        Err(scruple_cash_wallet::WalletError::WalletInUse(dir)) => {
            eprintln!("Waiting for the wallet at {dir}, which is open somewhere else...");
            WalletStore::lock_wallet_dir(&cli.wallet_dir)
        }
        result => result,
    }
    .map_err(|e| e.to_string())?;
    if !wallet_lock.locks_other_processes() {
        return Err(format!(
            "can't lock {}: this system doesn't support file locks, so other programs couldn't be \
             kept from using the wallet at the same time",
            cli.wallet_dir.display()
        ));
    }

    match cli.command {
        Commands::Init { soft_cap } => {
            let (wallet, mnemonic) =
                match Wallet::init(&cli.wallet_dir, network, cli.passphrase, soft_cap) {
                    Ok(v) => v,
                    Err(e) => {
                        wallet_lock.discard_if_unused();
                        return Err(e.to_string());
                    }
                };
            return print_json(&serde_json::json!({
                "network": network,
                "wallet_dir": cli.wallet_dir,
                "mnemonic": mnemonic,
                "sqisign_pubkey": hex::encode(wallet.sqisign_pubkey()),
            }));
        }
        Commands::InitSubseed {
            subseed,
            subseed_stdin,
            soft_cap,
        } => {
            let token = match read_subseed_arg(subseed, subseed_stdin) {
                Ok(t) => t,
                Err(e) => {
                    wallet_lock.discard_if_unused();
                    return Err(e);
                }
            };
            let wallet = match Wallet::from_sub_seed(
                &cli.wallet_dir,
                network,
                token.as_str(),
                cli.passphrase,
                soft_cap,
            ) {
                Ok(w) => w,
                Err(e) => {
                    wallet_lock.discard_if_unused();
                    return Err(e.to_string());
                }
            };
            return print_json(&serde_json::json!({
                "network": network,
                "wallet_dir": cli.wallet_dir,
                "wallet_type": "subseed",
                "subseed_index": wallet.subseed_index(),
                "sqisign_pubkey": hex::encode(wallet.sqisign_pubkey()),
            }));
        }
        Commands::Restore {
            mnemonic,
            subseed_index,
            federations,
            gap_limit,
        } => {
            let res = if let Some(idx) = subseed_index {
                Wallet::restore_sub_seed_from_mnemonic(
                    &cli.wallet_dir,
                    network,
                    &mnemonic,
                    idx,
                    cli.passphrase,
                    &federations,
                    gap_limit,
                )
                .await
            } else {
                Wallet::restore_from_mnemonic(
                    &cli.wallet_dir,
                    network,
                    &mnemonic,
                    cli.passphrase,
                    &federations,
                    gap_limit,
                )
                .await
            };
            let (_wallet, summaries) = match res {
                Ok(v) => v,
                Err(e) => {
                    wallet_lock.discard_if_unused();
                    return Err(e.to_string());
                }
            };
            return print_json(&summaries);
        }
        Commands::RestoreSubseed {
            subseed,
            subseed_stdin,
            mnemonic,
            subseed_index,
            federations,
            gap_limit,
        } => {
            let res = match (subseed, subseed_stdin, mnemonic, subseed_index) {
                (None, false, Some(phrase), Some(idx)) => {
                    Wallet::restore_sub_seed_from_mnemonic(
                        &cli.wallet_dir,
                        network,
                        &phrase,
                        idx,
                        cli.passphrase,
                        &federations,
                        gap_limit,
                    )
                    .await
                }
                (None, false, Some(_), None) => {
                    wallet_lock.discard_if_unused();
                    return Err(
                        "--subseed-index (>= 1) is required when using --mnemonic with restore-subseed"
                            .into(),
                    );
                }
                (tok, stdin_flag, None, None) if tok.is_some() || stdin_flag => {
                    let token = match read_subseed_arg(tok, stdin_flag) {
                        Ok(t) => t,
                        Err(e) => {
                            wallet_lock.discard_if_unused();
                            return Err(e);
                        }
                    };
                    Wallet::restore_from_sub_seed(
                        &cli.wallet_dir,
                        network,
                        token.as_str(),
                        cli.passphrase,
                        &federations,
                        gap_limit,
                    )
                    .await
                }
                _ => {
                    wallet_lock.discard_if_unused();
                    return Err(
                        "provide either --subseed / --subseed-stdin OR (--mnemonic + --subseed-index)"
                            .into(),
                    );
                }
            };
            let (_wallet, summaries) = match res {
                Ok(v) => v,
                Err(e) => {
                    wallet_lock.discard_if_unused();
                    return Err(e.to_string());
                }
            };
            return print_json(&summaries);
        }
        _ => {}
    }

    let mut wallet =
        Wallet::open(&cli.wallet_dir, network, cli.passphrase).map_err(|e| e.to_string())?;

    match cli.command {
        Commands::Init { .. }
        | Commands::InitSubseed { .. }
        | Commands::Restore { .. }
        | Commands::RestoreSubseed { .. }
        | Commands::ReceivePrepared { .. } => unreachable!(),
        Commands::DeriveSubseed { index, label, raw } => {
            let (slot, token, recorded_label) = match index {
                Some(idx) => {
                    let tok = wallet
                        .derive_sub_seed_token(idx)
                        .map_err(|e| e.to_string())?;
                    let final_label = if let Some(lbl) = label {
                        wallet
                            .set_sub_seed_status(idx, SubSeedSlotStatus::Active, Some(lbl.clone()))
                            .map_err(|e| e.to_string())?;
                        lbl
                    } else {
                        wallet
                            .provisioned_subseeds()
                            .into_iter()
                            .find(|r| r.subseed_index == idx)
                            .map(|r| r.label)
                            .unwrap_or_default()
                    };
                    (idx, tok, final_label)
                }
                None => {
                    let (idx, tok) = wallet
                        .provision_next_sub_seed(label.clone())
                        .map_err(|e| e.to_string())?;
                    (idx, tok, label.unwrap_or_default())
                }
            };
            if raw {
                println!("{}", token.as_str());
                Ok(())
            } else {
                print_json(&serde_json::json!({
                    "subseed_index": slot,
                    "label": recorded_label,
                    "subseed_token": token.as_str(),
                }))
            }
        }
        Commands::ConfirmSubseedIndex { next_index } => {
            let effective_next = wallet
                .confirm_next_subseed_index(next_index)
                .map_err(|e| e.to_string())?;
            print_json(&serde_json::json!({
                "subseed_allocation_confirmed": wallet.is_subseed_allocation_confirmed(),
                "next_subseed_index": effective_next,
            }))
        }
        Commands::Subseeds {
            retire,
            mark_compromised,
            label,
        } => {
            if retire.is_some() && mark_compromised.is_some() {
                return Err("provide only one of --retire or --mark-compromised".into());
            }
            if let Some(idx) = retire {
                let rec = wallet
                    .set_sub_seed_status(idx, SubSeedSlotStatus::Retired, label)
                    .map_err(|e| e.to_string())?;
                return print_json(&rec);
            }
            if let Some(idx) = mark_compromised {
                let rec = wallet
                    .set_sub_seed_status(idx, SubSeedSlotStatus::Compromised, label)
                    .map_err(|e| e.to_string())?;
                return print_json(&rec);
            }
            if label.is_some() {
                return Err(
                    "provide --retire <INDEX> or --mark-compromised <INDEX> when specifying --label"
                        .into(),
                );
            }
            if wallet.is_sub_seed() {
                return print_json(&serde_json::json!({
                    "wallet_type": "subseed",
                    "subseed_index": wallet.subseed_index(),
                }));
            }
            print_json(&serde_json::json!({
                "wallet_type": "primary",
                "subseed_allocation_confirmed": wallet.is_subseed_allocation_confirmed(),
                "next_subseed_index": wallet.next_subseed_index(),
                "provisioned_subseeds": wallet.provisioned_subseeds(),
            }))
        }
        Commands::Balance { fed_id, sync } => {
            if sync {
                let target_ids: Vec<Hash32> = if let Some(ref fh) = fed_id {
                    vec![parse_hex_array::<32>(fh, "fed_id")?]
                } else {
                    wallet
                        .data()
                        .federations
                        .values()
                        .map(|r| r.info.federation_id)
                        .collect()
                };
                for fid in target_ids {
                    wallet
                        .sync_note_states(&fid)
                        .await
                        .map_err(|e| e.to_string())?;
                }
            }
            let mut balances = wallet.balances();
            if let Some(ref fh) = fed_id {
                let filter = fh.trim().to_ascii_lowercase();
                balances.retain(|b| b.federation_id == filter);
            }
            for b in &balances {
                if b.retired_tree_note_count > 0 {
                    eprintln!(
                        "WARNING: federation {} has {} unspent note(s) ({} grains) in a RETIRED tree! Run `scruple-cash migrate --fed-id {}` before sunset.",
                        b.federation_id,
                        b.retired_tree_note_count,
                        b.retired_tree_grains,
                        b.federation_id
                    );
                }
            }
            print_json(&balances)
        }
        Commands::Join { urls, soft_cap } => {
            let info = wallet
                .join_federation(&urls, soft_cap)
                .await
                .map_err(|e| e.to_string())?;
            print_json(&info)
        }
        Commands::MintQuote { fed_id, amount } => {
            let fid = parse_hex_array::<32>(&fed_id, "fed_id")?;
            let quote = wallet
                .mint_quote(&fid, amount)
                .await
                .map_err(|e| e.to_string())?;
            print_json(&quote)
        }
        Commands::Mint {
            fed_id,
            quote_id,
            wait,
            timeout_secs,
        } => {
            let fid = parse_hex_array::<32>(&fed_id, "fed_id")?;
            let (note, resp) = if wait {
                wallet
                    .mint_wait(
                        &fid,
                        &quote_id,
                        Duration::from_secs(2),
                        Duration::from_secs(timeout_secs),
                    )
                    .await
                    .map_err(|e| e.to_string())?
            } else {
                wallet
                    .mint(&fid, &quote_id)
                    .await
                    .map_err(|e| e.to_string())?
            };
            print_json(&serde_json::json!({
                "note_id": note.id,
                "amount_grains": note.amount,
                "tree_id": note.tree_id,
                "leaf_index": note.leaf_index,
                "mint_response": resp,
            }))
        }
        Commands::Send {
            fed_id,
            amount,
            memo,
        } => {
            let fid = parse_hex_array::<32>(&fed_id, "fed_id")?;
            let res = wallet
                .send(&fid, amount, &memo)
                .await
                .map_err(|e| e.to_string())?;
            print_json(&res)
        }
        Commands::Receive { token } => {
            let (note, swap) = wallet.receive(&token).await.map_err(|e| e.to_string())?;
            print_json(&serde_json::json!({
                "received_note_id": note.id,
                "amount_grains": note.amount,
                "tree_id": note.tree_id,
                "leaf_index": note.leaf_index,
                "swap_response": swap,
            }))
        }
        Commands::PrepareReceive { fed_id, count, out } => {
            let fid = parse_hex_array::<32>(&fed_id, "fed_id")?;
            let bundle = wallet
                .prepare_receive_secrets(&fid, count)
                .map_err(|e| e.to_string())?;
            let json = bundle.to_json_zeroizing().map_err(|e| e.to_string())?;
            if let Some(ref path) = out {
                write_private_file(path, json.as_bytes())?;
                print_json(&serde_json::json!({
                    "federation_id": hex::encode(bundle.federation.info.federation_id),
                    "tree_id": bundle.federation.info.trees.active_tree_id,
                    "secret_count": bundle.secrets.len(),
                    "out": path,
                }))
            } else {
                println!("{}", json.as_str());
                Ok(())
            }
        }
        Commands::ImportPrepared {
            prepared_dir,
            prepared_passphrase,
            receipt_file,
        } => match (prepared_dir, receipt_file) {
            (Some(pdir), None) => {
                let mut store =
                    PreparedReceiveStore::open_or_create(&pdir, network, prepared_passphrase)
                        .map_err(|e| e.to_string())?;
                let receipts = store.pending_receipts();
                let mut imported = Vec::with_capacity(receipts.len());
                let mut ack_ids = Vec::with_capacity(receipts.len());
                for receipt in &receipts {
                    let (note, inserted) = wallet
                        .import_prepared_receive(receipt)
                        .await
                        .map_err(|e| e.to_string())?;
                    ack_ids.push(receipt.id.clone());
                    imported.push(serde_json::json!({
                        "receipt_id": receipt.id,
                        "note_id": note.id,
                        "amount_grains": note.amount,
                        "tree_id": note.tree_id,
                        "leaf_index": note.leaf_index,
                        "inserted": inserted,
                    }));
                }
                store
                    .acknowledge_imported(&ack_ids)
                    .map_err(|e| e.to_string())?;
                print_json(&serde_json::json!({
                    "imported_count": imported.len(),
                    "notes": imported,
                }))
            }
            (None, Some(rpath)) => {
                let raw = Zeroizing::new(
                    std::fs::read_to_string(&rpath)
                        .map_err(|e| format!("failed to read receipt {}: {e}", rpath.display()))?,
                );
                let receipt = PreparedReceiveReceipt::from_json(&raw).map_err(|e| e.to_string())?;
                let (note, inserted) = wallet
                    .import_prepared_receive(&receipt)
                    .await
                    .map_err(|e| e.to_string())?;
                print_json(&serde_json::json!({
                    "receipt_id": receipt.id,
                    "note_id": note.id,
                    "amount_grains": note.amount,
                    "tree_id": note.tree_id,
                    "leaf_index": note.leaf_index,
                    "inserted": inserted,
                }))
            }
            _ => Err("provide either --prepared-dir OR --receipt-file (not both)".into()),
        },
        Commands::Melt {
            fed_id,
            address,
            amount,
            speed,
            refund_note,
        } => {
            let fid = parse_hex_array::<32>(&fed_id, "fed_id")?;
            let sub = wallet
                .melt(&fid, &address, amount, speed.into(), refund_note)
                .await
                .map_err(|e| e.to_string())?;
            print_json(&sub)
        }
        Commands::MeltStatus { fed_id, quote_id } => {
            let fid = parse_hex_array::<32>(&fed_id, "fed_id")?;
            let quote = wallet
                .poll_melt(&fid, &quote_id)
                .await
                .map_err(|e| e.to_string())?;
            print_json(&quote)
        }
        Commands::RecoverPending => {
            let summary = wallet.recover_pending().await.map_err(|e| e.to_string())?;
            print_json(&summary)
        }
        Commands::Migrate { fed_id } => {
            let fid = parse_hex_array::<32>(&fed_id, "fed_id")?;
            let migrated = wallet
                .migrate_retired_notes(&fid)
                .await
                .map_err(|e| e.to_string())?;
            print_json(&serde_json::json!({
                "federation_id": fed_id,
                "migrated_notes": migrated,
            }))
        }
        Commands::HtlcCreate {
            invoice,
            fed_id,
            amount,
            htlc_digest,
            receiver_pk,
            locktime_secs,
            hash_type,
            sha256,
            memo,
        } => {
            let use_sha256 = sha256 || hash_type == CliHtlcHashType::Sha256;
            if invoice {
                if use_sha256 {
                    return Err(
                        "--sha256 / --hash-type sha256 is only supported when locking an HTLC note (omit --invoice and pass the 32-byte SHA-256 payment hash via --htlc-digest)"
                            .into(),
                    );
                }
                let (inv, preimage) = if let Some(ref fid_hex) = fed_id {
                    let fid = parse_hex_array::<32>(fid_hex, "fed_id")?;
                    wallet
                        .htlc_create_invoice_for_federation(&fid, amount)
                        .map_err(|e| e.to_string())?
                } else {
                    wallet
                        .htlc_create_invoice(amount)
                        .map_err(|e| e.to_string())?
                };
                print_json(&serde_json::json!({
                    "invoice": inv,
                    "preimage_hex": hex::encode(preimage),
                }))
            } else {
                let fid = parse_hex_array::<32>(
                    fed_id
                        .as_deref()
                        .ok_or("--fed-id is required when creating an HTLC note")?,
                    "fed_id",
                )?;
                let digest = parse_hex_array::<32>(
                    htlc_digest
                        .as_deref()
                        .ok_or("--htlc-digest is required when creating an HTLC note")?,
                    "htlc_digest",
                )?;
                let rx_pk = parse_hex_array::<PK_LEN>(
                    receiver_pk
                        .as_deref()
                        .ok_or("--receiver-pk is required when creating an HTLC note")?,
                    "receiver_pk",
                )?;
                if use_sha256 {
                    let (send_res, lock) = wallet
                        .htlc_create_sha256_note(&fid, amount, digest, rx_pk, locktime_secs, &memo)
                        .await
                        .map_err(|e| e.to_string())?;
                    print_json(&serde_json::json!({
                        "token": send_res.token,
                        "amount_grains": send_res.amount_grains,
                        "hash_type": "sha256",
                        "lock": lock,
                    }))
                } else {
                    let (send_res, lock) = wallet
                        .htlc_create_note(&fid, amount, digest, rx_pk, locktime_secs, &memo)
                        .await
                        .map_err(|e| e.to_string())?;
                    print_json(&serde_json::json!({
                        "token": send_res.token,
                        "amount_grains": send_res.amount_grains,
                        "lock": lock,
                    }))
                }
            }
        }
        Commands::HtlcClaim { token, preimage } => {
            let pre = parse_hex_array::<32>(&preimage, "preimage")?;
            let (note, swap) = wallet
                .htlc_claim(&token, pre)
                .await
                .map_err(|e| e.to_string())?;
            print_json(&serde_json::json!({
                "claimed_note_id": note.id,
                "amount_grains": note.amount,
                "tree_id": note.tree_id,
                "leaf_index": note.leaf_index,
                "swap_response": swap,
            }))
        }
        Commands::HtlcRefund { token } => {
            let (note, swap) = wallet
                .htlc_refund(&token)
                .await
                .map_err(|e| e.to_string())?;
            print_json(&serde_json::json!({
                "refunded_note_id": note.id,
                "amount_grains": note.amount,
                "tree_id": note.tree_id,
                "leaf_index": note.leaf_index,
                "swap_response": swap,
            }))
        }
        Commands::HtlcPreimage { token, sent_id } => {
            let status = match (token.as_deref(), sent_id.as_deref()) {
                (Some(tok), None) => wallet
                    .htlc_check_preimage(tok)
                    .await
                    .map_err(|e| e.to_string())?,
                (None, Some(id)) => wallet
                    .htlc_check_sent_preimage(id)
                    .await
                    .map_err(|e| e.to_string())?,
                _ => {
                    return Err(
                        "provide either a positional scashA... token OR --sent-id (not both)"
                            .into(),
                    )
                }
            };
            print_json(&status)
        }
        Commands::Pubkey => {
            println!("{}", hex::encode(wallet.sqisign_pubkey()));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn run_cli(args: &[&str]) -> Result<(), String> {
        let cli = Cli::try_parse_from(args).map_err(|e| e.to_string())?;
        run(cli).await
    }

    #[tokio::test]
    async fn cli_derive_subseed_records_explicit_index_refuses_reactivation_and_enforces_confirm() {
        let dir = tempfile::tempdir().unwrap();
        let dir_str = dir.path().to_str().unwrap();

        // 1. Fresh `init` primary wallet can run explicit `derive-subseed --index 1` (without `--label`),
        //    which persists slot 1 and advances next_subseed_index to 2.
        run_cli(&["scruple-cash", "--wallet-dir", dir_str, "init"])
            .await
            .expect("init");
        run_cli(&[
            "scruple-cash",
            "--wallet-dir",
            dir_str,
            "derive-subseed",
            "--index",
            "1",
        ])
        .await
        .expect("explicit derive-subseed --index 1 without label");

        let w = Wallet::open(dir.path(), Network::Devnet, None).unwrap();
        assert_eq!(w.next_subseed_index(), 2);
        assert_eq!(w.provisioned_subseeds().len(), 1);
        assert_eq!(w.provisioned_subseeds()[0].subseed_index, 1);
        assert_eq!(
            w.provisioned_subseeds()[0].status,
            SubSeedSlotStatus::Active
        );
        let phrase = w.mnemonic().to_string();
        drop(w);

        // Subsequent sequential `derive-subseed` allocates slot 2 (never duplicate slot 1).
        run_cli(&[
            "scruple-cash",
            "--wallet-dir",
            dir_str,
            "derive-subseed",
            "--label",
            "phone",
        ])
        .await
        .expect("sequential derive-subseed");
        let w = Wallet::open(dir.path(), Network::Devnet, None).unwrap();
        assert_eq!(w.next_subseed_index(), 3);
        assert_eq!(w.provisioned_subseeds().len(), 2);
        assert_eq!(w.provisioned_subseeds()[1].subseed_index, 2);
        assert_eq!(w.provisioned_subseeds()[1].label, "phone");
        drop(w);

        // 2. Marking slot 1 COMPROMISED and slot 2 RETIRED prevents CLI `--index` / `--label` reactivation.
        run_cli(&[
            "scruple-cash",
            "--wallet-dir",
            dir_str,
            "subseeds",
            "--mark-compromised",
            "1",
            "--label",
            "lost",
        ])
        .await
        .expect("mark slot 1 compromised");
        run_cli(&[
            "scruple-cash",
            "--wallet-dir",
            dir_str,
            "subseeds",
            "--retire",
            "2",
        ])
        .await
        .expect("retire slot 2");

        // Both `derive-subseed --index 1` and `derive-subseed --index 1 --label x` MUST fail.
        assert!(run_cli(&[
            "scruple-cash",
            "--wallet-dir",
            dir_str,
            "derive-subseed",
            "--index",
            "1",
        ])
        .await
        .is_err());
        assert!(run_cli(&[
            "scruple-cash",
            "--wallet-dir",
            dir_str,
            "derive-subseed",
            "--index",
            "1",
            "--label",
            "reactivate",
        ])
        .await
        .is_err());
        assert!(run_cli(&[
            "scruple-cash",
            "--wallet-dir",
            dir_str,
            "derive-subseed",
            "--index",
            "2",
            "--label",
            "reactivate-retired",
        ])
        .await
        .is_err());
        // Compromised -> Retired downgrade MUST also fail.
        assert!(run_cli(&[
            "scruple-cash",
            "--wallet-dir",
            dir_str,
            "subseeds",
            "--retire",
            "1",
        ])
        .await
        .is_err());
        // Retired -> Compromised escalation succeeds.
        run_cli(&[
            "scruple-cash",
            "--wallet-dir",
            dir_str,
            "subseeds",
            "--mark-compromised",
            "2",
        ])
        .await
        .expect("escalate slot 2 from retired to compromised");

        let w = Wallet::open(dir.path(), Network::Devnet, None).unwrap();
        let slots = w.provisioned_subseeds();
        assert_eq!(slots[0].status, SubSeedSlotStatus::Compromised);
        assert_eq!(slots[0].label, "lost");
        assert_eq!(slots[1].status, SubSeedSlotStatus::Compromised);
        drop(w);

        // 3. Imported/restored primary wallet refuses sequential `derive-subseed` until
        //    `confirm-subseed-index --next-index <N>` is run.
        let restored_dir = tempfile::tempdir().unwrap();
        let restored_str = restored_dir.path().to_str().unwrap();
        Wallet::from_mnemonic(restored_dir.path(), Network::Devnet, &phrase, None, None).unwrap();

        assert!(run_cli(&[
            "scruple-cash",
            "--wallet-dir",
            restored_str,
            "derive-subseed"
        ])
        .await
        .is_err());
        run_cli(&[
            "scruple-cash",
            "--wallet-dir",
            restored_str,
            "confirm-subseed-index",
            "--next-index",
            "4",
        ])
        .await
        .expect("confirm-subseed-index");
        run_cli(&[
            "scruple-cash",
            "--wallet-dir",
            restored_str,
            "derive-subseed",
        ])
        .await
        .expect("sequential derive-subseed after confirm");

        let restored = Wallet::open(restored_dir.path(), Network::Devnet, None).unwrap();
        assert!(restored.is_subseed_allocation_confirmed());
        assert_eq!(restored.provisioned_subseeds().len(), 1);
        assert_eq!(restored.provisioned_subseeds()[0].subseed_index, 4);
        assert_eq!(restored.next_subseed_index(), 5);
    }
}
