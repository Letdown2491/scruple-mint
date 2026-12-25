//! `scruple-cash` — Multi-Federation Post-Quantum Scruple eCash Wallet CLI (SIP-0002).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};

use scruple_cash_core::{Hash32, MeltSpeed, Network, PK_LEN};
use scruple_cash_wallet::{CompletedSendRecord, SendResult, Wallet, WalletStore};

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
    /// Deterministically restore notes from a 24-word BIP-39 mnemonic across one or more federations.
    Restore {
        /// 24-word English BIP-39 mnemonic phrase.
        #[arg(long)]
        mnemonic: String,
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
    /// Resume and reconcile any interrupted write-ahead sends, melts, receives, or mints, and print
    /// the token of any finished send that was cut off before it was printed.
    RecoverPending,
    /// Migrate unspent notes from retired Merkle trees into the federation's active tree.
    Migrate {
        /// 64-hex federation_id.
        #[arg(long)]
        fed_id: String,
    },
    /// Generate a fresh HTLC invoice (preimage saved in wallet) or lock an HTLC scashA... note.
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
        /// 64-hex BLAKE3 htlc_digest (required when locking a note).
        #[arg(long)]
        htlc_digest: Option<String>,
        /// 166-hex (83-byte) receiver SQIsign Level 1 public key (required when locking a note).
        #[arg(long)]
        receiver_pk: Option<String>,
        /// Locktime offset in seconds from federation BFT consensus epoch_timestamp.
        #[arg(long, default_value_t = 600)]
        locktime_secs: u64,
        /// Optional memo embedded in scashA token.
        #[arg(long, default_value = "")]
        memo: String,
    },
    /// Claim a post-quantum BLAKE3 + SQIsign HTLC scashA... note by supplying the 32-byte preimage.
    HtlcClaim {
        /// Portable scashA... HTLC token string.
        token: String,
        /// 64-hex 32-byte HTLC preimage.
        #[arg(long)]
        preimage: String,
    },
    /// Refund an expired HTLC/P2PK scashA... note after BFT epoch_timestamp >= locktime.
    HtlcRefund {
        /// Portable scashA... HTLC token string.
        token: String,
    },
    /// Print this wallet's deterministic 83-byte SQIsign Level 1 public key (hex) for P2PK/HTLC locks.
    Pubkey,
}

fn parse_hex_array<const N: usize>(hex_str: &str, label: &str) -> Result<[u8; N], String> {
    let raw = hex::decode(hex_str.trim()).map_err(|e| format!("invalid {label} hex: {e}"))?;
    raw.try_into()
        .map_err(|_| format!("{label} must be exactly {N} bytes ({} hex chars)", N * 2))
}

fn print_json<T: serde::Serialize>(val: &T) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(val).map_err(|e| e.to_string())?
    );
    Ok(())
}

/// Forgets a finished send once its token has been printed. Only warns on failure, because the send
/// worked, and a script that saw an error might pay again.
fn confirm_printed(wallet: &mut Wallet, request_id: &str) {
    if let Err(e) = wallet.confirm_send(request_id) {
        eprintln!("Warning: the token was sent, but recover-pending will print it again: {e}");
    }
}

/// Adds sends that finished earlier but were cut off before printing their token. Everything already
/// in `recovered` stays, because the wallet keeps only the newest finished sends.
fn add_unconfirmed_sends(
    recovered: &mut Vec<SendResult>,
    completed: &BTreeMap<String, CompletedSendRecord>,
) {
    let just_recovered: BTreeSet<String> = recovered
        .iter()
        .map(|sent| sent.swap.request_id.clone())
        .collect();
    recovered.extend(
        completed
            .iter()
            .filter(|(request_id, _)| !just_recovered.contains(*request_id))
            .map(|(_, done)| done.result.clone()),
    );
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
    // Only one process may use a `--wallet-dir` at a time, including apps built on the FFI (#5).
    let _wallet_lock = match WalletStore::try_lock_wallet_dir(&cli.wallet_dir) {
        Err(scruple_cash_wallet::WalletError::WalletInUse(dir)) => {
            eprintln!("Waiting for the wallet at {dir}, which is open somewhere else...");
            WalletStore::lock_wallet_dir(&cli.wallet_dir).map(Some)
        }
        result => result,
    }
    .map_err(|e| e.to_string())?;

    match cli.command {
        Commands::Init { soft_cap } => {
            let (wallet, mnemonic) =
                Wallet::init(&cli.wallet_dir, network, cli.passphrase, soft_cap)
                    .map_err(|e| e.to_string())?;
            return print_json(&serde_json::json!({
                "network": network,
                "wallet_dir": cli.wallet_dir,
                "mnemonic": mnemonic,
                "sqisign_pubkey": hex::encode(wallet.sqisign_pubkey()),
            }));
        }
        Commands::Restore {
            mnemonic,
            federations,
            gap_limit,
        } => {
            let (_wallet, summaries) = Wallet::restore_from_mnemonic(
                &cli.wallet_dir,
                network,
                &mnemonic,
                cli.passphrase,
                &federations,
                gap_limit,
            )
            .await
            .map_err(|e| e.to_string())?;
            return print_json(&summaries);
        }
        _ => {}
    }

    let mut wallet =
        Wallet::open(&cli.wallet_dir, network, cli.passphrase).map_err(|e| e.to_string())?;

    match cli.command {
        Commands::Init { .. } | Commands::Restore { .. } => unreachable!(),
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
            print_json(&res)?;
            confirm_printed(&mut wallet, &res.swap.request_id);
            Ok(())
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
            let mut summary = wallet.recover_pending().await.map_err(|e| e.to_string())?;
            add_unconfirmed_sends(&mut summary.recovered_sends, &wallet.data().completed_sends);
            print_json(&summary)?;
            for sent in &summary.recovered_sends {
                confirm_printed(&mut wallet, &sent.swap.request_id);
            }
            Ok(())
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
            memo,
        } => {
            if invoice {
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
                let (send_res, lock) = wallet
                    .htlc_create_note(&fid, amount, digest, rx_pk, locktime_secs, &memo)
                    .await
                    .map_err(|e| e.to_string())?;
                print_json(&serde_json::json!({
                    "token": send_res.token,
                    "amount_grains": send_res.amount_grains,
                    "lock": lock,
                }))?;
                confirm_printed(&mut wallet, &send_res.swap.request_id);
                Ok(())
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
        Commands::Pubkey => {
            println!("{}", hex::encode(wallet.sqisign_pubkey()));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple_cash_core::SwapResponse;

    fn sent(request_id: &str) -> SendResult {
        SendResult {
            token: format!("token-{request_id}"),
            amount_grains: 1,
            fee_grains: 1,
            change_grains: 0,
            swap: SwapResponse {
                request_id: request_id.to_string(),
                out_tree_id: 0,
                leaf_indices: vec![0],
                new_root: [0; 32],
                epoch_id: 0,
                epoch_timestamp: 0,
                guardian_sigs: Vec::new(),
            },
        }
    }

    #[test]
    fn recover_pending_prints_every_token_once() {
        // "evicted" was just recovered, but the wallet no longer keeps it. "earlier" finished in a
        // run that was cut off before printing it.
        let mut recovered = vec![sent("evicted"), sent("kept")];
        let completed = ["kept", "earlier"]
            .into_iter()
            .map(|id| {
                let record = CompletedSendRecord {
                    result: sent(id),
                    recorded_seq: 0,
                };
                (id.to_string(), record)
            })
            .collect();

        add_unconfirmed_sends(&mut recovered, &completed);

        let tokens: Vec<&str> = recovered.iter().map(|s| s.token.as_str()).collect();
        assert_eq!(tokens, ["token-evicted", "token-kept", "token-earlier"]);
    }
}
