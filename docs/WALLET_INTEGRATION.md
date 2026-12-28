# Scruple eCash Wallet Developer Integration Guide (SIP-0002 v1.1)

> [!WARNING]
> **EXPERIMENTAL, UNAUDITED SOFTWARE — USE WITH CAUTION ON MAINNET.**
>
> `scruple-mint` and `scruple-cash-wallet` are available for **Mainnet (`--network mainnet`, `xsl1...`)**, **Testnet (`--network testnet`, `txsl1...`)**, and **Devnet (`--network devnet`, `dxsl1...`)**, but have **NOT** yet undergone independent cryptographic or security audits. There is real risk of loss of funds — enforce conservative per-federation soft balance caps, stage integrations on `devnet`/`testnet` first, and warn users not to hold more `XSL` than they are willing to lose.

This guide documents how to integrate **SIP-0002 v1.1 100% Post-Quantum Federated Scruple eCash** into wallets and applications (`scruple-gui`, `scruple-android`, `scruple-pay`, `scruple-talk`, and third-party clients). Every Rust method signature, HTTP route, JSON payload field, and error code below is verified directly against the current `scruple-mint` workspace.

---

## 1. Two Integration Paths & Transport Model

### Path A: Rust SDK (`scruple-cash-wallet`) — Recommended for Native Wallets
Embed [`scruple-cash-wallet`](../crates/scruple-cash-wallet) directly in Rust applications (`scruple-gui`, desktop/CLI wallets) or expose it to mobile apps via UniFFI / JNI / C-ABI bindings. The SDK handles:
- 24-word BIP-39 deterministic secret & recovery-hint derivation (`scruple-ecash-hd-v1`) AND **SIP-0003 (`scruple-subseed-v1` / `xslsubA...`)** one-way isolated sub-seed wallets with strictly monotonic persisted HD counters per `(federation_id, tree_id)`
- Optional ChaCha20-Poly1305 passphrase-encrypted atomic `wallet.json` persistence (`0600` on Unix)
- Multi-guardian failover (`FederationClient`) across all $N$ guardian URLs
- Normative **`3M > 2N`** BFT quorum-intersection checks and **$M$-of-$N$ NIST FIPS-204 ML-DSA-65** root attestation verification
- 1,024-leaf privacy subtree caching (`GET /v1/merkle/subtree/{tree_id}/{bucket_index}`)
- Off-thread Winterfell FRI-based BLAKE3 STARK proving (`scruple-cash-zk::prove_swap_melt`, `<= 65,536` B)
- Mandatory swap-on-receipt, confirmation-atomic melts (Path A & Path B), retired-tree migration, and post-quantum BLAKE3 + SQIsign HTLC swaps

Add to your `Cargo.toml`:
```toml
[dependencies]
scruple-cash-core = { git = "https://github.com/scruple-money/scruple-mint" }
scruple-cash-zk = { git = "https://github.com/scruple-money/scruple-mint" }
scruple-cash-wallet = { git = "https://github.com/scruple-money/scruple-mint" }
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

### Path B: Kotlin SDK (`sdk/kotlin`, Android & JVM) — Recommended for Android / Compose / JVM Wallets
Use the ready-made coroutine-native Kotlin SDK in [`sdk/kotlin`](../sdk/kotlin/README.md) (`:scruple-cash-core` + `:scruple-cash-android`), backed by [`crates/scruple-cash-ffi`](../crates/scruple-cash-ffi) via Mozilla UniFFI. It provides `ScrupleWallet` with a reactive `StateFlow<WalletSnapshot>`, `Grains` exact currency helpers, `watchMintQuote` / `watchMelt` progress `Flow`s, offline `ScrupleToken` / `ScrupleAddress` inspection, and `ScrupleAndroidWallet` with automatic hardware-backed Android Keystore encryption.

### Path C: Direct HTTP/JSON API (`scruple-mint-api`) — For Third-Party Clients & Services
Non-Rust wallets, `scruple-pay` HTTP `402` gateways, and web/mobile clients can call the guardian HTTP/JSON API directly while using `scruple-cash-core` + `scruple-cash-zk` (or a compatible pure-Rust/WASM prover) for commitments, nullifiers, `scashA...` tokens, ML-DSA-65 verification, and STARK proving.

### HTTPS / Transport Note
- **Wallet Client (`scruple-cash-wallet` / `scruple-cash`):** Natively supports **`https://` (TLS 1.3 via `rustls` with Mozilla WebPKI root certificates)** out of the box, while still permitting `http://127.0.0.1:...` for local Devnet and integration tests. **Always use `https://`** (e.g., behind Cloudflare Tunnel, Caddy, or Nginx) for all non-loopback endpoints.
- **Mint Gateway (`scruple-mint-api` / `scruple-mint`):** Remains 100% pure Rust (zero C/C++ or elliptic-curve crates in protocol/server layers) and binds plain HTTP locally (`127.0.0.1:3338`). For public Testnet or production deployments, terminate PQ-TLS (`TLS 1.3` with `X25519MLKEM768`) at a reverse proxy (Cloudflare Tunnel / Caddy / Nginx / Envoy) or expose via **Tor `.onion` hidden services**. Set `trust_forwarded_for: true` in `ApiConfig` (or `--trust-forwarded-for` on `scruple-mint serve`) only when running behind a trusted reverse proxy so per-IP rate limiting keys off the real client IP.

---

## 2. Step-by-Step Wallet Lifecycle

All examples below target **`Network::Testnet`** (`txsl1p...` v1 single-key, `txsl1z...` v2 multisig). Swap in **`Network::Mainnet`** (`xsl1p...` / `xsl1z...`) for Mainnet or **`Network::Devnet`** (`dxsl1...`) for local regtest/devnet testing.

### 2.1 Initialize & Restore a Multi-Federation Wallet

#### Rust SDK (`Wallet::init`, `Wallet::open`, `Wallet::restore_from_mnemonic`)
```rust
use scruple_cash_core::Network;
use scruple_cash_wallet::{Wallet, WalletStore};

// `Wallet` doesn't lock its folder. Hold this lock for as long as the wallet is open, so nothing
// else can open it. `true` creates the folder if it's missing.
let _lock = WalletStore::try_lock_wallet_dir("./testnet-wallet", true)?;

// 1. Initialize a fresh 24-word BIP-39 wallet (optionally ChaCha20-Poly1305 encrypted)
let (mut wallet, mnemonic_24) = Wallet::init(
    "./testnet-wallet",
    Network::Testnet,
    Some("optional-wallet-passphrase".into()),
    Some(10_000_000_000), // default per-federation soft balance cap (100 XSL)
)?;
println!("BACK UP OFFLINE: {mnemonic_24}");
println!("SQIsign L1 pubkey (83 B hex): {}", hex::encode(wallet.sqisign_pubkey()));

// 2. Re-open an existing wallet (enforces active Network match)
drop(wallet); // Never keep two copies open. The older one would save over the newer one.
let mut wallet = Wallet::open(
    "./testnet-wallet",
    Network::Testnet,
    Some("optional-wallet-passphrase".into()),
)?;

// 3. Deterministic 24-word BIP-39 restore across one or more federations:
//    - Scans retired + active trees using `scruple-ecash-hd-v1`
//    - Pads & shuffles `/v1/restore` batches to multiples of 64 (decoy 16-byte tags)
//    - Pads & shuffles `/v1/checkstate` batches to min 32 / multiples of 32 (decoy 32-byte nfs)
//    - Splits batches across all N guardians
//    - Advances persisted monotonic HD counters to `max_discovered_counter + 1 + 16`
let (restored_wallet, summaries) = Wallet::restore_from_mnemonic(
    "./restored-testnet-wallet",
    Network::Testnet,
    &mnemonic_24,
    Some("optional-wallet-passphrase".into()),
    &["http://127.0.0.1:3338".to_string()],
    Some(200), // gap_limit (defaults to DEFAULT_RESTORE_GAP_LIMIT = 200)
).await?;
```

#### Direct HTTP/JSON (`POST /v1/restore` & `POST /v1/checkstate`)

Derive candidate secrets and 16-byte lookup tags per `(federation_id, tree_id, counter)`:
```text
secret_i     = BLAKE3("scruple-ecash-secret-v1" || master_seed_64 || fed_id_32 || u32_le(tree_id) || u32_le(counter))
hint_tag_i   = BLAKE3("scruple-ecash-hint-v1"   || 0x02 || secret_i)[0..16]
hint_key_i   = BLAKE3("scruple-ecash-hint-v1"   || 0x01 || secret_i)
hint_nonce_i = BLAKE3("scruple-ecash-hint-v1"   || 0x03 || secret_i)[0..12]
```

**`POST /v1/restore`** (max `256` tags; pad with random 16-byte decoys to a multiple of `64` and shuffle):
```json
// Request
{
  "hint_tags": [
    "a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "..."
  ]
}

// Response (200 OK)
{
  "hints": [
    {
      "tag": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
      "tree_id": 0,
      "leaf_index": 12,
      "ciphertext": "<112-hex chars = 56-byte ChaCha20-Poly1305 ciphertext>"
    }
  ]
}
```
Decrypt each `ciphertext` locally to `u64_le(amount) || lock_hash_32` (`40` B plaintext), recompute `note_id`, `cm`, and `nf`, then verify spent status with **`POST /v1/checkstate`** (max `1,024` nullifiers; pad with random 32-byte decoys to min `32` and multiples of `32`, shuffle, and split across guardians):
```json
// Request
{
  "tree_id": 0,
  "nullifiers": [
    "<64-hex nullifier>",
    "..."
  ]
}

// Response (200 OK)
{
  "tree_id": 0,
  "states": ["UNSPENT", "SPENT", "PENDING", "PRUNED"]
}
```

> [!IMPORTANT]
> After restoring notes up to `max_discovered_counter` in `(federation_id, tree_id)`, **NEVER reset the HD counter to `0`**. Set `next_counter = max(existing_next, max_discovered_counter + 1 + 16)` to prevent secret and AEAD nonce reuse.

#### SIP-0003 Multi-Device & Agent Isolation (`scruple-subseed-v1` / `xslsubA...`)

> [!WARNING]
> **NEVER run two live SIP-0002 wallets concurrently from the same raw 24-word BIP-39 mnemonic.** Walking overlapping `counter` / `send_counter` spaces causes equal-amount nullifier collisions (bricking the second note) and `RECOVERY_HINTS_TABLE` overwrites. Always provision a dedicated **SIP-0003** one-way sub-seed (`xslsubA...`, `subseed_index >= 1`) from the primary wallet for each secondary device, headless AI agent, or merchant daemon.

```rust
use scruple_cash_core::Network;
use scruple_cash_wallet::{SubSeedSlotStatus, Wallet};

// 1. Primary human wallet allocates the next sequential child slot (1, 2, 3, ...)
//    and persists non-secret slot metadata (refuses index 0; refuses on sub-seed wallets).
//    NOTE: If the primary wallet was imported/restored from existing words (`from_mnemonic` /
//    `restore_from_mnemonic`), confirm the starting slot index first so live sub-wallets on
//    other devices are never handed a duplicate slot:
if !primary_wallet.is_subseed_allocation_confirmed() {
    primary_wallet.confirm_next_subseed_index(1)?; // or max_known_slot + 1
}
let (slot_idx, subseed_token) = primary_wallet.provision_next_sub_seed(Some("agent-1".into()))?;
// Explicit-index derivation also persists active slot metadata & advances `next_subseed_index`
// (and refuses `Retired` or `Compromised` slots):
// let subseed_token = primary_wallet.derive_sub_seed_token(1)?;

// 2. Initialize the secondary/agent wallet strictly from the `xslsubA...` envelope.
//    NEVER persists the master 24-word mnemonic on disk.
let mut agent_wallet = Wallet::from_sub_seed(
    "./agent-1-wallet",
    Network::Testnet,
    subseed_token.as_str(),
    Some("agent-passphrase".into()),
    Some(1_000_000_000), // tighter pocket-change cap for hot runtime
)?;
assert!(agent_wallet.is_sub_seed());
assert_eq!(agent_wallet.subseed_index(), Some(slot_idx));
assert_eq!(agent_wallet.mnemonic_opt(), None);

// 3. Restore a sub-seed wallet from its `xslsubA...` envelope (two-pass /v1/restore):
let (restored_agent, _summaries) = Wallet::restore_from_sub_seed(
    "./restored-agent-1",
    Network::Testnet,
    subseed_token.as_str(),
    Some("agent-passphrase".into()),
    &["https://g1.testnet.example.com".to_string()],
    None,
).await?;

// 4. Or perform SIP-0003 §3.5 targeted recovery of slot `k` directly from the master 24 words
//    (persists ONLY the isolated sub-seed on disk — never stores the 24-word master phrase):
let (_recovered_slot, _summaries) = Wallet::restore_sub_seed_from_mnemonic(
    "./recovered-slot-1",
    Network::Testnet,
    &mnemonic_24,
    1,
    Some("agent-passphrase".into()),
    &["https://g1.testnet.example.com".to_string()],
    None,
).await?;

// 5. Compromise / retirement tracking on the primary wallet (strictly monotonic: `Retired` and
//    `Compromised` slots can never be reactivated; `Compromised` is permanent):
primary_wallet.set_sub_seed_status(1, SubSeedSlotStatus::Compromised, Some("rotated".into()))?;
```

CLI provisioning & recovery (`scruple-cash`, piping over stdin to keep `xslsubA...` out of process arguments):
```bash
# Primary wallet provisions next sequential slot and pipes directly to sub-wallet init:
scruple-cash --network testnet --wallet-dir ./primary derive-subseed --label agent-1 --raw \
  | scruple-cash --network testnet --wallet-dir ./agent-1 init-subseed --subseed-stdin

# After restoring a primary wallet from existing 24 words, confirm the next unused slot index
# before sequential `derive-subseed` allocation (avoids colliding with live sub-wallets):
scruple-cash --network testnet --wallet-dir ./restored-primary confirm-subseed-index --next-index 3

# Restore slot 1 from either its xslsubA... token or the master 24-word phrase:
scruple-cash --network testnet --wallet-dir ./agent-1-restored restore \
  --mnemonic "<24 words>" --subseed-index 1 --federations https://g1.testnet.example.com
```

---

### 2.2 Join & Verify a Federation

Before trusting any federation, a wallet MUST verify:
1. `info.network` matches the wallet's active `--network` (`devnet`, `testnet`, or `mainnet`).
2. **BFT Quorum-Intersection Invariant (`3M > 2N`):**
   - `custody.mode == "federated_xsl2_tiered"` requires `2 <= N <= 15`, `M <= N`, and strictly **`3 * M > 2 * N`** (e.g. `3-of-4`, `4-of-5`, `5-of-7`, `7-of-10`, `9-of-13`, `11-of-15`). Unsafe quorums like `2-of-3`, `2-of-4`, `3-of-5`, `4-of-7`, and `1-of-5` **MUST be rejected**.
   - `custody.mode == "single_node_dev"` (alias `"single_xsl1"`) requires strictly `1-of-1`.
3. `compute_federation_id(M, N, suite_id, guardians) == info.federation_id` (guardians sorted ascending by `mldsa65_pk`; mutable `url`/`name` excluded).
4. **$M$-of-$N$ ML-DSA-65 Root Attestation:** Fetch `GET /v1/merkle/root/{active_tree_id}` and verify at least `M` distinct registered guardians signed the canonical `EpochAttestation` digest:
   ```text
   attest_digest = BLAKE3(
     "scruple-ecash-epoch-v1"
     || federation_id (32 B)
     || u64_le(epoch_id)
     || u64_le(epoch_timestamp)
     || u32_le(tree_id)
     || u32_le(leaf_count)
     || anchor_root (32 B)
   )
   // Verified via NIST FIPS-204 ML-DSA-65 with context = b"scruple-ecash-bft-v1"
   ```

#### Rust SDK (`Wallet::join_federation`, `Wallet::set_soft_balance_cap`)
```rust
// Supply 1 or more bootstrap guardian URLs; SDK merges all N guardian URLs for failover
let info = wallet.join_federation(
    &[
        "http://g0.testnet.example:3338".to_string(),
        "http://g1.testnet.example:3338".to_string(),
    ],
    Some(5_000_000_000), // per-federation soft balance cap (50 XSL)
).await?;

let fed_id = info.federation_id;
wallet.set_soft_balance_cap(&fed_id, 2_000_000_000)?;
```

#### Direct HTTP/JSON (`GET /v1/info` & `GET /v1/merkle/root/{tree_id}`)
```json
// GET /v1/info -> 200 OK
{
  "federation_id": "<64-hex>",
  "network": "testnet",
  "suite_id": 1,
  "status": "ACTIVE",
  "migration_target_fed_id": null,
  "migration_deadline_unix": null,
  "custody": {
    "mode": "federated_xsl2_tiered",
    "threshold": 3,
    "guardians_total": 4,
    "guardians": [
      {
        "guardian_id": 0,
        "name": "guardian-0",
        "url": "http://g0.testnet.example:3338",
        "mldsa65_pk": "<3904-hex = 1952-byte FIPS-204 ML-DSA-65 pk>",
        "cold_master_pk": "<166-hex = 83-byte SQIsign L1 pk>",
        "hot_master_pk": "<166-hex = 83-byte SQIsign L1 pk>"
      }
    ],
    "cold_vault_addrs": ["txsl1z..."],
    "hot_pool_addrs": ["txsl1z..."],
    "hot_pool_cap_grains": 50000000000,
    "hot_hourly_rate_limit_grains": 5000000000,
    "hot_daily_rate_limit_grains": 25000000000,
    "hot_refill_threshold_grains": 10000000000
  },
  "trees": {
    "active_tree_id": 0,
    "retired_trees": []
  },
  "fees": {
    "swap_fee_grains": 1,
    "min_melt_fee_reserve_grains": 5000
  },
  "limits": {
    "min_mint_grains": 5000,
    "max_mint_grains": 100000000000,
    "min_melt_grains": 5000,
    "max_melt_grains": 50000000000,
    "max_stark_proof_bytes": 65536
  },
  "l1_policy": {
    "standard_confirmations": 6,
    "fast_confirmations": null,
    "fast_mint_max_grains": 0,
    "melt_batch_interval_secs": 120,
    "melt_timeout_secs": 86400,
    "late_deposit_monitor_secs": 2592000
  },
  "epoch_id": 0,
  "epoch_timestamp": 1800000000,
  "bft_epoch_seq": 48211
}
```
```json
// GET /v1/merkle/root/0 -> 200 OK
{
  "tree_id": 0,
  "state": "ACTIVE",
  "leaf_count": 42,
  "anchor_root": "<64-hex>",
  "epoch_id": 15,
  "epoch_timestamp": 1800001200,
  "guardian_sigs": [
    { "guardian_id": 0, "signature": "<6618-hex = 3309-byte ML-DSA-65 sig>" },
    { "guardian_id": 1, "signature": "<6618-hex>" },
    { "guardian_id": 2, "signature": "<6618-hex>" }
  ]
}
```

---

### 2.3 Deposit / Mint (`XSL` L1 -> eCash, Zero STARK Required)

#### Rust SDK (`Wallet::mint_quote`, `Wallet::poll_mint_quote`, `Wallet::mint`, `Wallet::mint_wait`)
```rust
use std::time::Duration;

// 1. Request an L1 xsl2: deposit quote (enforces >= 5,000 DUST_FLOOR & soft balance cap)
let quote = wallet.mint_quote(&fed_id, 200_000).await?;
println!("Send {} grains on L1 to {}", quote.amount_grains, quote.address);

// 2. After paying `quote.address` on Scruple L1, poll or wait until state == PAID, then mint:
let (note, mint_resp) = wallet.mint_wait(
    &fed_id,
    &quote.quote_id,
    Duration::from_secs(5),
    Duration::from_secs(1800),
).await?;
println!("Minted {} grains at tree {} leaf {}", note.amount, note.tree_id, note.leaf_index);
```

#### Direct HTTP/JSON (`POST /v1/mint/quote/xsl`, `GET /v1/mint/quote/xsl/{quote_id}`, `POST /v1/mint/xsl`)
```json
// 1. POST /v1/mint/quote/xsl
// Derive a fresh per-quote 83-byte SQIsign Level-1 `claim_pubkey` (e.g. via `derive_mint_claim_keypair`).
{
  "amount_grains": 200000,
  "claim_pubkey": "<166-hex SQIsign Round-3 Level-1 pubkey>"
}

// Response (200 OK)
{
  "quote_id": "mq_9f3c2a1b4d5e6f708192a3b4c5d6e7f8",
  "address": "txsl1z...",
  "amount_grains": 200000,
  "credited_grains": 0,
  "confirmations": 0,
  "required_confirmations": 6,
  "state": "UNPAID",
  "expiry_unix": 1800003600,
  "monitor_until_unix": 1802595600,
  "l1_txid": null,
  "claim_pubkey": "<166-hex>",
  "guardian_sigs": [ /* >= M ML-DSA-65 sigs over v2 attestation binding claim_pubkey */ ]
}
```
Before sending L1 funds to `address`, verify that `quote.claim_pubkey` matches the public key you sent, verify `>= M` ML-DSA-65 `guardian_sigs` over `compute_mint_quote_attestation_digest_for`, and cross-check across `>= M` guardians.

Poll **`GET /v1/mint/quote/xsl/{quote_id}`** until `"state": "PAID"` (states: `UNPAID`, `SEEN_MEMPOOL`, `PAID`, `ISSUED`, `EXPIRED`, `DOUBLE_SPEND_DETECTED`). Note that expired quotes continue to be monitored on L1 for `late_deposit_monitor_secs` (30 days) and automatically reopen `EXPIRED -> PAID` if a valid in-bounds deposit confirms. Any supplemental quotes surfaced in `additional_quote_ids` automatically inherit the parent quote's `claim_pubkey`.

Once `PAID`, allocate a fresh monotonic HD `secret`, compute `note_id = BLAKE3("scruple-ecash-noteid-v1" || secret)` and encrypted ChaCha20-Poly1305 `recovery_hint`, sign `compute_mint_claim_digest(fed_id, quote_id, tree_id, credited_grains, outputs)` with the quote's SQIsign `claim_sk`, and submit **`POST /v1/mint/xsl`** (no STARK proof needed; authenticated by SQIsign `claim_sig` verified independently by every BFT guardian; strictly distinct `note_id`s; `sum(outputs.amount) == credited_grains`; `1 <= amount < 2^62`; idempotent on identical owner retry):
```json
// 2. POST /v1/mint/xsl
{
  "quote_id": "mq_9f3c2a1b4d5e6f708192a3b4c5d6e7f8",
  "tree_id": 0,
  "outputs": [
    {
      "amount": 200000,
      "lock_hash": "0000000000000000000000000000000000000000000000000000000000000000",
      "note_id": "<64-hex>",
      "recovery_hint": {
        "tag": "<32-hex>",
        "ciphertext": "<136-hex>"
      }
    }
  ],
  "claim_sig": "<352-hex SQIsign Round-3 Level-1 signature>"
}

// Response (200 OK)
{
  "quote_id": "mq_9f3c2a1b4d5e6f708192a3b4c5d6e7f8",
  "tree_id": 0,
  "leaf_indices": [0],
  "new_root": "<64-hex>",
  "epoch_id": 1,
  "epoch_timestamp": 1800000000,
  "guardian_sigs": [ /* >= M ML-DSA-65 sigs */ ]
}
```
After minting, verify the ML-DSA-65 `guardian_sigs` (`leaf_count = max(leaf_indices) + 1`) and cache the 1,024-leaf subtree via `GET /v1/merkle/subtree/{tree_id}/{leaf_index / 1024}`.

---

### 2.4 Send eCash (`scashA...` Portable Bearer Notes)

#### Rust SDK (`Wallet::send`)
```rust
// Selects 1..=4 bearer notes, refreshes 1,024-leaf subtree bucket, proves STARK /v1/swap,
// attaches sender change recovery hint at output index 0, and encodes `scashA...` with 4-byte checksum.
let send_res = wallet.send(&fed_id, 50_000, "coffee").await?;
println!("Send this token to recipient: {}", send_res.token);
println!("Fee: {} grains, Change: {} grains", send_res.fee_grains, send_res.change_grains);
```

#### Direct HTTP/JSON (`GET /v1/merkle/subtree/{tree_id}/{bucket_index}` + `POST /v1/swap`)

1. Fetch the 1,024-leaf privacy subtree bucket (`bucket_index = leaf_index / 1024`):
```json
// GET /v1/merkle/subtree/0/0 -> 200 OK
{
  "tree_id": 0,
  "bucket_index": 0,
  "bucket_height": 10,
  "leaves": ["<64-hex leaf 0>", "... 1,024 entries ..."],
  "upper_siblings": ["<64-hex level 10>", "... 18 entries to root ..."],
  "anchor_root": "<64-hex>",
  "epoch_id": 1,
  "epoch_timestamp": 1800000000,
  "guardian_sigs": [ /* >= M ML-DSA-65 sigs */ ]
}
```
Verify `anchor_root` against an attested `GET /v1/merkle/root/{tree_id}` and locally build the 28-sibling `MerklePath` without ever querying a single `leaf_index`.

2. Build outputs (put sender's HD change output at **index `0`** if `change > 0` so `recovery_hints[0]` zips with `leaf_indices[0]`, and put the recipient bearer note with a fresh OS-random 32-byte `secret` at index `1`). Compute `bind_digest = compute_swap_bind_digest(&request_id, &recovery_hints)` and prove with `scruple_cash_zk::prove_swap_melt` (`<= 65,536` bytes raw).

3. Submit **`POST /v1/swap`** (idempotent on `(request_id)` and `(in_tree_id, nullifiers[0])`):
```json
// POST /v1/swap
{
  "request_id": "swap_send_0123456789abcdef01234567",
  "in_tree_id": 0,
  "out_tree_id": 0,
  "anchor_root": "<64-hex>",
  "nullifiers": ["<64-hex>"],
  "out_commitments": ["<64-hex change cm>", "<64-hex recipient cm>"],
  "in_lock_hashes": ["0000000000000000000000000000000000000000000000000000000000000000"],
  "fee": 1,
  "bind_digest": "<64-hex>",
  "stark_proof_b64": "<standard base64 STARK proof <= 65,536 raw bytes>",
  "lock_witnesses": [],
  "recovery_hints": [
    { "tag": "<32-hex>", "ciphertext": "<112-hex>" }
  ]
}

// Response (200 OK)
{
  "request_id": "swap_send_0123456789abcdef01234567",
  "out_tree_id": 0,
  "leaf_indices": [1, 2],
  "new_root": "<64-hex>",
  "epoch_id": 2,
  "epoch_timestamp": 1800000000,
  "guardian_sigs": [ /* >= M ML-DSA-65 sigs */ ]
}
```

4. Encode the recipient's output (`leaf_index = leaf_indices[1]`) as `TokenV1::encode_string()` (`scashA...`, ~115–135 chars including 4-byte `BLAKE3("scruple-ecash-token-v1" || payload)[0..4]` checksum).

---

### 2.5 Receive eCash (Mandatory Swap-on-Receipt)

> [!IMPORTANT]
> Incoming `scashA...` bearer notes carry a `secret` generated by the **sender**, so they are **neither double-spend-safe nor recoverable from the receiver's 24-word seed** until swapped. Wallets **MUST immediately execute `/v1/swap`** into a fresh receiver-HD-derived secret + recovery hint upon receipt!

#### Rust SDK (`Wallet::receive`)
```rust
// Decodes & verifies scashA... 4-byte checksum, auto-joins & verifies federation if new
// (network + 3M > 2N + federation_id + ML-DSA-65 root attestation + soft cap),
// fetches 1,024-leaf privacy subtree bucket, persists PendingReceiveRecord for HTTP-drop
// idempotency, proves STARK /v1/swap into a receiver-HD secret + recovery hint!
let (received_note, swap_resp) = bob_wallet.receive(&scasha_token).await?;
println!("Swapped & secured {} grains at leaf {}", received_note.amount, received_note.leaf_index);
```

#### Direct HTTP/JSON Flow
1. Decode strictly with `TokenV1::decode_string(token_str)` (checks `scashA` prefix, unpadded base64url, 4-byte BLAKE3 checksum, canonical LEB128 varints, zero trailing bytes, `1 <= amount < 2^62`, `leaf_index < 2^28`, reserved flag bits == 0).
2. Verify/join federation via `GET /v1/info` + `GET /v1/merkle/root/{in_tree_id}` (`network`, `3M > 2N`, `federation_id == token.fed_id`, ML-DSA-65 quorum sigs).
3. Fetch `GET /v1/merkle/subtree/{in_tree_id}/{leaf_index / 1024}` and verify inclusion of each incoming note commitment.
4. Allocate and durably persist `(out_tree_id, rx_counter, request_id)` **before** calling `POST /v1/swap` so any retry after a dropped HTTP response submits identical parameters and receives the cached `200 OK` receipt.
5. Prove STARK for `out_amount = sum(incoming.amount) - info.fees.swap_fee_grains` with `recovery_hints = [encrypt_recovery_hint(&rx_secret, out_amount, &BEARER_LOCK_HASH)]`, call `POST /v1/swap`, verify ML-DSA-65 sigs, and cache the new subtree path.

#### Seedless Bearer Receive via Prepared Receive Secrets (SIP-0002 §3.6 / §8.6)

Wallets that keep their BIP-39 mnemonic or SIP-0003 sub-seed behind biometrics can prepare a bounded, refillable pool (`1..=32`, well below `DEFAULT_RESTORE_GAP_LIMIT = 200`) of one-way deterministic receive secrets while unlocked, allowing a separate directory-locked `PreparedReceiveStore` (zero seed/mnemonic) to execute mandatory STARK swap-on-receipt immediately for incoming **plain bearer** `scashA...` tokens while the wallet stays locked:

```rust
use scruple_cash_core::Network;
use scruple_cash_wallet::{PreparedReceiveStore, Wallet};

// 1. While unlocked (works identically for primary mnemonic and SIP-0003 sub-seed wallets):
//    Prepare/refill up to 8 unused secrets on `active_tree_id` without creating restore gaps.
let bundle = wallet.prepare_receive_secrets(&fed_id, 8)?;

// 2. Store in a SEPARATE directory (e.g. encrypted under a non-biometric Keystore key):
let mut receiver = PreparedReceiveStore::open_or_create(
    "./prepared-receive-store",
    Network::Testnet,
    Some("non-biometric-passphrase".into()),
)?;
receiver.store_bundle(bundle)?;

// 3. While main wallet is locked: claim incoming plain bearer `scashA...` immediately!
//    - Rejects P2PK/HTLC locks (`UnlockRequired::LockedToken`), tree rotations
//      (`UnlockRequired::TreeRotated`), and empty pools (`UnlockRequired::PoolExhausted`).
//    - Rejects unknown federations (C8: never auto-joins untrusted `token.gateway_url`).
//    - Persists pre-swap WAL before proving/`POST /v1/swap` for crash-safe idempotency.
let receipt = receiver.receive(&incoming_scasha_token).await?;

// 3b. On app restart, recover any interrupted pre-swap WAL entries:
//     - Retries idempotently without consuming additional secrets.
//     - On `409`/`410`, checks padded `/v1/restore` first to recover our output note if it
//       committed (e.g., server idempotency cache evicted), and otherwise cleans up dead WAL
//       entries once quorum `/v1/checkstate` confirms `Spent | Pruned` (always keeping the
//       counter permanently in `consumed_counters`, reported in `summary.abandoned_keys`).
//     - For manual cleanup, inspect `receiver.pending_receive_keys()` and call
//       `receiver.abandon_pending(&key, false).await?` (refuses committed, `Pending`, or still
//       `Unspent` entries unless `force = true`; never reuses the consumed counter).
let recovery = receiver.recover_pending().await?;

// 4. On next full-wallet unlock: cryptographically verify & import pending receipts
//    (re-deriving `secret` and `request_id`, verifying ML-DSA-65 + Merkle inclusion, and
//    confirming any matching `Unclaimed` outbox entry via quorum `/v1/checkstate`),
//    acknowledge imported IDs, and refill the pool:
let pending = receiver.pending_receipts();
let imported = wallet.import_prepared_receives(&pending).await?;
let ack_ids: Vec<String> = pending.iter().map(|r| r.id.clone()).collect();
receiver.acknowledge_imported(&ack_ids)?;
let refilled = wallet.prepare_receive_secrets(&fed_id, 8)?;
receiver.store_bundle(refilled)?;
```

> [!WARNING]
> **Post-Import Bearer Secret Exposure (SIP-0002 §3.6 / §8.6):** Compromising `PreparedReceiveStore` never exposes `master_seed_64`, other HD counters, P2PK/HTLC SQIsign keys, or L1 mint-claim keys. However, a prepared `secret_i` **remains the permanent bearer spend secret of the note received into it even after verified import into the full wallet**, until that note is later spent or rotated to a fresh unlocked counter. Keep `PreparedReceiveStore` in a separate, access-controlled/encrypted directory, and self-swap imported notes on unlock if your threat model requires strict post-import separation.

---

### 2.6 Withdraw / Melt (eCash -> Scruple L1 `xsl1p...` / `xsl1z...`)

Melts follow a **confirmation-atomic state machine** (`UNPAID -> PENDING | AWAITING_REFILL -> BROADCAST -> CONFIRMED | REFUNDED`). Nullifiers are locked in `PENDING_NULLIFIERS_TABLE` (and change commitments are held uncommitted) until the batched Hot Pool L1 transaction reaches `>= standard_confirmations`.

#### Rust SDK (`Wallet::melt`, `Wallet::poll_melt`)
```rust
use scruple_cash_core::{MeltSpeed, MeltState};

// Validates Bech32m checksum & network HRP (`txsl1p...`/`txsl1z...` on Testnet) and >= 5,000 grains,
// requests quote, computes melt `bind_digest`, proves STARK `/v1/melt/xsl`.
// Set `use_refund_note = false` for Path A (Clean Un-spend, default) or `true` for Path B (BFT Refund-Note Mint).
let sub = wallet.melt(
    &fed_id,
    "txsl1p...",
    50_000,
    MeltSpeed::Batched, // or MeltSpeed::Immediate
    false,              // Path A clean un-spend on timeout/failure
).await?;
println!("Melt quote {} state: {:?}", sub.quote.quote_id, sub.response.state);

// Poll until terminal state; `poll_melt` automatically reconciles local notes:
// - Confirmed: marks inputs Spent, activates held change notes at `change_leaf_indices`
// - Refunded (Path A, refund_leaf_index == None): restores original input notes back to Unspent
// - Refunded (Path B, refund_leaf_index == Some(idx)): marks inputs Spent, activates refund + change notes
let status = wallet.poll_melt(&fed_id, &sub.quote.quote_id).await?;
match status.state {
    MeltState::Pending | MeltState::AwaitingRefill | MeltState::Broadcast => { /* keep polling */ }
    MeltState::Confirmed => println!("L1 txid confirmed: {:?}", status.l1_txid.map(hex::encode)),
    MeltState::Refunded => println!("Safely refunded (zero lost funds)"),
    MeltState::Unpaid | MeltState::Expired => {}
}
```

#### Direct HTTP/JSON (`POST /v1/melt/quote/xsl`, `POST /v1/melt/xsl`, `GET /v1/melt/quote/xsl/{quote_id}`)
```json
// 1. POST /v1/melt/quote/xsl
{
  "address": "txsl1p...",
  "amount_grains": 50000,
  "speed": "batched"
}

// Response (200 OK)
{
  "quote_id": "mlq_0000000000000002",
  "address": "txsl1p...",
  "amount_grains": 50000,
  "fee_reserve_grains": 5000,
  "speed": "batched",
  "state": "UNPAID",
  "expiry_unix": 1800003600,
  "l1_txid": null,
  "confirmations": 0,
  "required_confirmations": 6,
  "change_leaf_indices": [],
  "refund_leaf_index": null,
  "guardian_sigs": []
}
```

Compute `melt_amount = amount_grains + fee_reserve_grains` and canonical melt `bind_digest` (committing to `request_id`, `quote_id`, `recipient_addr_version`, `recipient_addr_hash`, `amount_grains`, `refund_note_id` or `[0u8; 32]`, `refund_lock_hash` or `[0u8; 32]`, and `hints_hash`) via `compute_melt_bind_digest(...)`, then prove STARK (`fee = 0` permitted on melts) and submit **`POST /v1/melt/xsl`**:
```json
// 2. POST /v1/melt/xsl
{
  "request_id": "melt_0123456789abcdef01234567",
  "quote_id": "mlq_0000000000000002",
  "in_tree_id": 0,
  "out_tree_id": 0,
  "anchor_root": "<64-hex>",
  "nullifiers": ["<64-hex>"],
  "out_commitments": ["<64-hex optional change cm>"],
  "in_lock_hashes": ["0000000000000000000000000000000000000000000000000000000000000000"],
  "fee": 0,
  "bind_digest": "<64-hex>",
  "stark_proof_b64": "<standard base64 STARK proof <= 65,536 raw bytes>",
  "lock_witnesses": [],
  "refund_note_id": null,
  "refund_lock_hash": null,
  "recovery_hints": [
    { "tag": "<32-hex>", "ciphertext": "<112-hex>" }
  ]
}

// Response (200 OK)
{
  "request_id": "melt_0123456789abcdef01234567",
  "quote_id": "mlq_0000000000000002",
  "state": "PENDING",
  "l1_txid": null,
  "confirmations": 0,
  "required_confirmations": 6,
  "change_leaf_indices": [],
  "refund_leaf_index": null,
  "epoch_id": 3,
  "epoch_timestamp": 1800000000,
  "guardian_sigs": [ /* >= M ML-DSA-65 sigs */ ]
}
```
Poll **`GET /v1/melt/quote/xsl/{quote_id}`** (returns the `MeltQuote` JSON object with updated `state`, `l1_txid`, `confirmations`, `change_leaf_indices`, `refund_leaf_index`, and `guardian_sigs`).

---

### 2.7 Cross-Federation PQ HTLC Swaps & Retired-Tree Migration

#### Cross-Federation Post-Quantum HTLC Swap (BLAKE3 + SQIsign Round-3 Level 1)
All `locktime` comparisons are evaluated strictly against the federation's BFT consensus `epoch_timestamp` (never local wall clocks).

```rust
use scruple_cash_core::compute_htlc_digest;
use scruple_cash_wallet::cross_fed_htlc_swap;

// Step-by-step manual API:
// 1. Receiver (Bob) creates an HTLC invoice (persists 32-byte preimage locally)
let (invoice, preimage) = bob.htlc_create_invoice(20_000)?;
let htlc_digest = compute_htlc_digest(&preimage);
let bob_pk = bob.sqisign_pubkey();

// 2. Sender locks an HTLC note on a federation (`locktime = epoch_timestamp + 600s`)
let (send_res, htlc_lock) = alice.htlc_create_note(
    &fed_a_id,
    20_500,
    htlc_digest,
    router_pk,
    600,
    "cross-fed leg A",
).await?;

// 3. Receiver claims before `epoch_timestamp < locktime` by supplying preimage + SQIsign sig
let (claimed_note, _swap) = router.htlc_claim(&send_res.token, preimage).await?;

// 4. Or sender reclaims after `epoch_timestamp >= locktime` via refund path
// let (refunded_note, _swap) = alice.htlc_refund(&send_res.token).await?;

// Or use the turnkey orchestrator helper across Alice (Fed A), Router (Fed A & B), and Bob (Fed B):
let swap_result = cross_fed_htlc_swap(
    &mut alice,
    &mut router,
    &mut bob,
    &fed_a_id,
    &fed_b_id,
    20_000, // Bob invoice amount on Fed B
    500,    // Routing fee on Fed A
    600,    // Fed A locktime offset (MUST be > Fed B locktime)
    180,    // Fed B locktime offset
).await?;
```

#### Automatic Retired-Tree Migration (Cross-Tree Swap)
Whenever `info.trees.retired_trees` is non-empty, migrate unspent notes from retired trees into `active_tree_id` well before `sunset_unix` (after which retired trees transition to `PRUNED` and return `410 Gone`):
```rust
let migrated_count = wallet.migrate_retired_notes(&fed_id).await?;
```

---

## 3. Complete HTTP/JSON Endpoint & Error Reference

### Endpoints (`scruple-mint-api`)

| Method & Path | Rate-Limit Class | Request Body | Response (`200 OK`) | Notes |
| --- | --- | --- | --- | --- |
| `GET /health` | None | — | `{"status":"ok"}` | Liveness probe |
| `GET /v1/info` | None | — | `FederationInfo` | Network, `3M > 2N` custody, trees, fees, limits, L1 policy |
| `GET /v1/merkle/root/{tree_id}` | None | — | `MerkleRootResponse` | Attested by `>= M` ML-DSA-65 sigs; `410` if pruned |
| `GET /v1/merkle/subtree/{tree_id}/{bucket_index}` | None | — | `MerkleSubtreeResponse` | **Normative privacy sync:** 1,024-leaf bucket + 18 upper siblings + sigs |
| `GET /v1/merkle/path/{tree_id}/{leaf_index}` | None | — | `MerklePathResponse` | 28-node path fallback only (avoid before swap from same IP) |
| `POST /v1/mint/quote/xsl` | `Quote` | `MintQuoteRequest` | `MintQuote` | Binds SQIsign `claim_pubkey`; returns random `mq_<32 hex>` + `xsl2:` deposit address; `503` if `MIGRATING` |
| `GET /v1/mint/quote/xsl/{quote_id}` | None | — | `MintQuote` | Poll until `state == "PAID"` |
| `POST /v1/mint/xsl` | `Quote` | `MintRequest` | `MintResponse` | Requires SQIsign `claim_sig`; idempotent on identical owner retry; `401` on missing/invalid sig; `402` if not `PAID` |
| `POST /v1/swap` | `SwapOrMelt` | `SwapRequest` | `SwapResponse` | Off-lock STARK pre-verify + `<= 64 KB` cap; idempotent by `request_id`/`nullifiers[0]` |
| `POST /v1/melt/quote/xsl` | `Quote` | `MeltQuoteRequest` | `MeltQuote` | Validates Bech32m HRP + checksum + `amount_grains >= 5,000` |
| `GET /v1/melt/quote/xsl/{quote_id}` | None | — | `MeltQuote` | Poll `PENDING` / `AWAITING_REFILL` / `BROADCAST` / `CONFIRMED` / `REFUNDED` |
| `POST /v1/melt/xsl` | `SwapOrMelt` | `MeltRequest` | `MeltResponse` | Off-lock STARK pre-verify + `<= 64 KB` cap; locks nullifiers `PENDING` (never `SPENT` on submit) |
| `POST /v1/checkstate` | `RestoreOrCheck` | `CheckStateRequest` | `CheckStateResponse` | Max `1,024` nullifiers per request |
| `POST /v1/restore` | `RestoreOrCheck` | `RestoreRequest` | `RestoreResponse` | Max `256` 16-byte `hint_tags` per request |

Default JSON body cap: **`262,144` bytes (`256 KiB`)**. Default per-IP token buckets (`RateLimitConfig::default()`): `Quote` (`burst 20, 5/s`), `SwapOrMelt` (`burst 15, 5/s`), `RestoreOrCheck` (`burst 30, 10/s`).

### Structured Error Responses & HTTP Status Codes

Every error response (including malformed JSON and body-limit rejections) returns:
```json
{ "code": 1001, "detail": "STARK proof verification failed: ..." }
```

| HTTP Status | `code` | Constant | Meaning & Client Action |
| --- | --- | --- | --- |
| `400 Bad Request` | `1000` | `INVALID_REQUEST` | Malformed JSON, invalid path parameter, bad `bind_digest`, invalid Bech32m/network address, amount/shape out of bounds, invalid `recovery_hint` ciphertext length (must be 68 B v2 or 56 B legacy v1), or insufficient `fee`. Fix request; do not blindly retry. |
| `400 Bad Request` | `1001` | `STARK_VERIFICATION_FAILED` | STARK proof failed off-lock verification. Re-check inputs/anchor/witness. |
| `400 Bad Request` | `1002` | `PROOF_TOO_LARGE` | `stark_proof_b64` exceeds `65,536` raw bytes (`MAX_STARK_PROOF_BYTES`). |
| `400 Bad Request` | `1004` | `LOCK_VERIFICATION_FAILED` | Missing/invalid P2PK or HTLC SQIsign signature, wrong preimage, or locktime mismatch against consensus `epoch_timestamp`. |
| `400 Bad Request` | `1005` | `QUOTE_EXPIRED` | Melt quote passed `expiry_unix`. Request a fresh melt quote. |
| `400 Bad Request` | `1006` | `INVALID_ANCHOR_ROOT` | `anchor_root` fell outside the 4,096-root rolling window. Refresh subtree & re-prove. |
| `401 Unauthorized` | `1007` | `MINT_AUTH_FAILED` | Missing or invalid SQIsign `claim_sig` on `POST /v1/mint/xsl` (or legacy quote without a bound `claim_pubkey`). Sign `compute_mint_claim_digest` with the quote's owner key. |
| `402 Payment Required` | `2001` | `PAYMENT_REQUIRED` | `POST /v1/mint/xsl` called while deposit quote is not yet `PAID`. Wait for L1 confirmations and retry. |
| `404 Not Found` | `3001` | `NOT_FOUND` | Unknown route, `quote_id`, `tree_id`, or `leaf_index`. |
| `405 Method Not Allowed` | `1000` | `INVALID_REQUEST` | Unsupported HTTP method for a known route. |
| `409 Conflict` | `4001` | `CONFLICT` | Idempotency parameter mismatch (`request_id` or `quote_id` reused with different parameters) or tree rotated mid-swap. |
| `409 Conflict` | `4002` | `NULLIFIER_ALREADY_SPENT` | Input note was already spent (`SPENT_NULLIFIERS_TABLE`), including concurrent spends under a different `request_id`. |
| `409 Conflict` | `4003` | `NULLIFIER_PENDING` | Input note is currently locked in an in-flight L1 melt (`PENDING_NULLIFIERS_TABLE`), including concurrent melts under a different `request_id`. |
| `410 Gone` | `4010` | `TREE_PRUNED` | Referenced `tree_id` was pruned past `sunset_unix`. |
| `413 Payload Too Large` | `1003` | `BODY_TOO_LARGE` | Raw HTTP request body exceeded gateway `max_body_bytes` (`256 KiB`). |
| `429 Too Many Requests` | `4290` | `RATE_LIMITED` | Per-IP token bucket exhausted. Back off or fail over to another guardian gateway. |
| `500 Internal Server Error` | `5000` | `INTERNAL_ERROR` | Storage, local L1 RPC, or BFT quorum failure. Safe to fail over to another guardian or retry idempotently. |
| `503 Service Unavailable` | `5001`–`5004` | `SERVICE_UNAVAILABLE`, `FEDERATION_MIGRATING`, `INSUFFICIENT_HOT_LIQUIDITY`, `CIRCUIT_BREAKER_TRIPPED` | Federation migrating (stop new mints, migrate notes), hot pool awaiting Cold->Hot refill, or signer circuit breaker tripped. |

### Idempotent Retry Rules
- **`POST /v1/mint/xsl`:** Retrying the exact same `(quote_id, tree_id, outputs)` with a valid SQIsign `claim_sig` after `ISSUED` returns `200 OK` with the cached `MintResponse` (randomized fresh signatures from the bound `claim_pubkey` are accepted). Any altered output with a valid owner signature returns `409 Conflict`; missing/invalid signatures return `401 Unauthorized`.
- **`POST /v1/swap`:** Retrying the exact same `(request_id, in_tree_id, out_tree_id, nullifiers, out_commitments, fee, bind_digest)` returns `200 OK` with the cached `SwapResponse`. Reusing `request_id` with different parameters returns `409 Conflict` (`4001 CONFLICT`); submitting a different `request_id` against an already-spent or pending nullifier returns `409 Conflict` (`4002 NULLIFIER_ALREADY_SPENT` or `4003 NULLIFIER_PENDING`).
- **`POST /v1/melt/xsl`:** Retrying the exact same `MeltRequest` returns `200 OK` with the current `MeltResponse` (`PENDING` / `AWAITING_REFILL` / `BROADCAST` / `CONFIRMED` / `REFUNDED`). Reusing `request_id` with different parameters returns `409` (`4001 CONFLICT`); submitting a different `request_id` against a pending or spent nullifier returns `409` (`4003 NULLIFIER_PENDING` or `4002 NULLIFIER_ALREADY_SPENT`). If a timed-out melt recovers via **Path A (Clean Un-spend)**, the note's nullifier is released back to `UNSPENT` and can be re-melted under a fresh `quote_id` + `request_id` while retries of the old `request_id` still return `REFUNDED`.
- **Proxy headers:** Clients and upstream proxies **must not** manually set `CF-Connecting-IP` when talking to Cloudflare-fronted guardians (Cloudflare rejects client-supplied `CF-Connecting-IP` with `403` to prevent rate-limit spoofing). Use `X-Forwarded-For` if an intermediate proxy needs to record client IP.

---

## 4. Wallet Security & Privacy Checklist

Before shipping any wallet integration, verify every item below:

- [ ] **Mandatory Swap-on-Receipt:** Immediately swap every incoming `scashA...` bearer note into a receiver-HD-derived note with an encrypted recovery hint; visibly warn users if any offline token is still un-swapped.
- [ ] **Persist Before Broadcast (Idempotency & Nonce Safety):** Durably persist monotonic HD counter allocations and `(request_id, hd_counter)` retry records **before** sending `/v1/mint/xsl`, `/v1/swap`, or `/v1/melt/xsl`. Never reset HD counters to `0` after restore (`next = max + 1 + 16`).
- [ ] **Strict BFT Quorum & Attestation Verification:** Reject any federation violating `3M > 2N` (unless explicit `1-of-1` `single_node_dev`), verify `compute_federation_id`, verify `info.network == active_network`, verify `quote.claim_pubkey` matches the per-quote SQIsign key you submitted on `POST /v1/mint/quote/xsl`, and verify `>= M` distinct ML-DSA-65 guardian signatures on every mint quote, root, mint, and swap response.
- [ ] **1,024-Leaf Privacy Subtree Sync:** Cache note Merkle paths at mint/swap time and refresh via `GET /v1/merkle/subtree/{tree_id}/{leaf_index / 1024}` (confirming the subtree's `anchor_root` matches an ML-DSA-65 attested root). Never query `/v1/merkle/path/{tree_id}/{leaf_index}` immediately before spending from the same guardian/IP.
- [ ] **Padded, Shuffled, Split Privacy Queries:** Pad every `/v1/checkstate` batch with random 32-byte decoys to min `32` and multiples of `32`; pad every `/v1/restore` batch with random 16-byte decoys to multiples of `64`; uniformly shuffle and distribute batches across all $N$ guardians (and/or distinct Tor circuits).
- [ ] **Per-Federation Pocket-Change Caps & Failover:** Enforce configurable per-federation soft balance caps (`soft_balance_cap_grains`), store all $N$ guardian URLs for automatic failover, and monitor `status == "MIGRATING"` and `retired_trees[].sunset_unix` for timely user exit/migration.
- [ ] **Strict L1 Address & Dust Validation:** Validate Bech32m checksums and network-scoped HRPs (`dxsl` / `txsl` / `xsl`) plus `amount_grains >= 5,000` (`DUST_FLOOR`) client-side before requesting melt quotes or generating STARK proofs.
- [ ] **Multi-Device / Agent Isolation (`SIP-0003`):** Never run two live eCash wallets concurrently from one raw 24-word mnemonic. Provision a one-way `xslsubA...` sub-seed (`subseed_index >= 1`) from the primary wallet, refuse nested derivation on sub-seed wallets, and never persist master mnemonics on secondary/agent runtimes.
- [ ] **Prepared Receive Secrets Boundary (`SIP-0002` §3.6 / §8.6):** If supporting seedless bearer receive while locked, keep `PreparedReceiveStore` in a separate directory, bound unused reservations to `<= 32` (`MAX_PREPARED_RECEIVE_SECRETS`), enforce plain-bearer-only / pinned-federation / single-use WAL / verified-import invariants, and disclose that a prepared `secret_i` remains the received note's bearer spend secret even after verified import until spent or rotated.
- [ ] **Zero Classical Elliptic Curves & Zero C/C++ Crypto:** Keep all client crypto 100% post-quantum (BLAKE3, Winterfell FRI STARK, SQIsign Round-3 Level 1, NIST FIPS-204 ML-DSA-65, ChaCha20-Poly1305).
