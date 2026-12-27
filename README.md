# scruple-mint

[![Status: Experimental (Mainnet Available)](https://img.shields.io/badge/status-Experimental%20(Mainnet%20Available)-orange.svg)](#)
[![CI](https://github.com/scruple-money/scruple-mint/actions/workflows/ci.yml/badge.svg)](https://github.com/scruple-money/scruple-mint/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![100% Pure Rust](https://img.shields.io/badge/Rust-100%25%20Pure%20Rust-orange.svg)](#)
[![Post-Quantum](https://img.shields.io/badge/Post--Quantum-BLAKE3%20%2B%20STARK%20%2B%20SQIsign%20%2B%20ML--DSA--65-purple.svg)](#post-quantum-architecture-sip-0002-v11)
[![Spec: SIP-0002](https://img.shields.io/badge/spec-SIP--0002%20v1.1-informational.svg)](https://github.com/scruple-money/sips/blob/master/sip-0002.md)

**100% pure-Rust, 100% post-quantum federated eCash mint and multi-federation wallet stack for [Scruple (`XSL` / `℈`)](https://github.com/scruple-money/scruple)**, implementing **[SIP-0002 v1.1](https://github.com/scruple-money/sips/blob/master/sip-0002.md)** directly over unmodified Scruple L1 (`xsl2:` M-of-N SQIsign multisig) settlement.

> [!WARNING]
> **EXPERIMENTAL, UNAUDITED SOFTWARE — USE WITH CAUTION ON MAINNET!**
>
> `scruple-mint` is available for Scruple **Mainnet (`--network mainnet`)**, **Testnet (`--network testnet`)**, and **Devnet (`--network devnet`)**, but its STARK AIR circuit, distributed BFT state machine, `xsl2:` vault management, and wallet have **NOT** yet undergone independent cryptographic or security audits.
>
> **There is real risk of loss of funds.** On Mainnet, run true multi-server distributed BFT federations (`init-guardian` -> `assemble-federation` -> `serve --peer-bind ...`), configure conservative `--hot-cap`, `--hourly-limit`, `--daily-limit`, and wallet soft balance caps, and never deposit or custody more `XSL` than you are willing to lose.
>
> **v0.2 Multi-Server Distributed BFT:** `scruple-mint` now supports true multi-server distributed `3M > 2N` BFT consensus (`init-guardian` -> `assemble-federation` -> `serve --peer-bind ...`), where each guardian server holds **only its own single Hot SQIsign + ML-DSA-65 key** (zero Cold seeds on any server), runs 2-phase ML-DSA-65 `Prepare`/`Commit`/`CommitQc` consensus with durable equivocation locks, view-change failover, automatic `/internal/v1/bft/log` catch-up, independent per-guardian L1 deposit/confirmation consensus, and distributed `M-of-N` partial SQIsign `xsl2:` melt signing. See [`docs/MULTI_SERVER_FEDERATION.md`](docs/MULTI_SERVER_FEDERATION.md) for the full multi-server operator guide.

---

## Architecture Overview

```text
  ┌───────────────────────────────────────────────────────────────────────────┐
  │                        Scruple L1 (Unmodified Consensus)                  │
  │  ┌───────────────────────────────────┐  ┌──────────────────────────────┐  │
  │  │ Tier 1: Cold Reserve xsl2: Vault  │  │ Tier 2: Hot Payout xsl2: Pool│  │
  │  │ ~90–95% reserves · Air-gapped QR  │─▶│ ~5–10% capped · Rate-limited │  │
  │  │ SQIsign Round-3 L1 M-of-N (N<=15) │  │ IsolatedHotSigner breaker    │  │
  │  └───────────────────────────────────┘  └──────────────────────────────┘  │
  └─────────────────────────▲──────────────────────────────┬──────────────────┘
                            │ L1 Deposits (direct-to-Cold) │ Batched Melts
                            │ (independent full-node RPC)  │ (>= 6 confs + RBF)
  ┌─────────────────────────┴──────────────────────────────▼──────────────────┐
  │            Federated Mint (3M > 2N BFT Quorum, e.g. 3-of-4 / 5-of-7)      │
  │  • NIST FIPS-204 ML-DSA-65 BFT votes, epoch root attestations & clock     │
  │  • Depth-28 BLAKE3 Merkle trees (2^28 capacity, 75% auto-rotation)        │
  │  • cm-bound nullifiers + confirmation-gated melt state machine (redb)     │
  │  • Parallel off-lock Winterfell FRI STARK verifier (<= 64 KB proof cap)   │
  └─────────────────────────▲──────────────────────────────┬──────────────────┘
                            │ HTTPS (via PQ-TLS proxy/Tor) │ M-of-N attested roots
                            │ /v1/mint, /v1/swap, /v1/melt │ & 1,024-leaf subtrees
  ┌─────────────────────────┴──────────────────────────────▼──────────────────┐
  │                  Multi-Federation Wallet (`scruple-cash`)                 │
  │  • Proves full in-circuit BLAKE3 STARKs (hidden amounts + bind_digest)    │
  │  • Portable ~125-char `scashA...` bearer notes (4-byte BLAKE3 checksum)   │
  │  • Mandatory swap-on-receipt + 24-word BIP-39 ChaCha20-Poly1305 recovery  │
  │  • Post-quantum BLAKE3 + SQIsign cross-federation atomic HTLC swaps       │
  └───────────────────────────────────────────────────────────────────────────┘
```

### Post-Quantum Architecture (SIP-0002 v1.1)

Every crate is **100% pure Rust** with **zero C/C++ build dependencies**, **zero classical elliptic curves**, **zero pairings**, and **zero trusted setup**:

| Layer | Primitive / Mechanism | Security Properties |
| --- | --- | --- |
| **L1 Vault Custody (`xsl2:`)** | **SQIsign Round-3 Level 1** (`sqisign-rs = "=0.6.1"`, 83 B pubkey, 176 B compressed sig) M-of-N multisig (`1 <= M <= N <= 15`) | Tiered **Cold Reserve (~90–95%, air-gapped `xslms1:p:` QR)** + capped, rate-limited **Hot Payout Pool (~5–10%)** with `IsolatedHotSigner` circuit breaker; zero threshold DKG |
| **BFT Consensus & Quorum Safety** | **NIST FIPS-204 ML-DSA-65** (`fips204`) + normative **`3M > 2N`** quorum-intersection invariant | Sub-millisecond `$M$-of-$N$` epoch root attestations, clamped monotonic BFT `epoch_timestamp`, and strict rejection of unsafe quorums (`2-of-3`, `2-of-4`, `3-of-5`, `4-of-7`, `1-of-5`) across guardian init, BFT, and wallets |
| **L2 Commitments & Merkle Trees** | **BLAKE3** (`pure` feature, zero C/asm) over depth-28 append-only trees (`2^28` leaves/tree) | Domain-separated `note_id`, `cm`, `cm`-bound `nf` (immune to secret-reuse collisions), 75% auto-rotation + cross-tree swaps (`in_tree_id -> out_tree_id`) |
| **L2 Privacy & Value Conservation** | **Winterfell FRI STARK** (`suite_id = 0x01: PQ-STARK-BLAKE3`) | Full in-circuit BLAKE3 AIR verifying Merkle inclusion, `cm`-bound `nf`, strict `1 <= amount < 2^62`, exact 64-bit value conservation, and **`bind_digest`** constrained both in-circuit and in Fiat-Shamir |
| **Conditional Locks** | **SQIsign L1 P2PK** + **BLAKE3 HTLC** | Evaluated strictly against BFT `epoch_timestamp` (never local wall clock); powers instant post-quantum cross-federation atomic swaps |
| **Bearer Notes & Seed Recovery** | `scashA...` (canonical LEB128 + 4-byte BLAKE3 checksum) + **24-word BIP-39** + **ChaCha20-Poly1305** | Mandatory swap-on-receipt, persisted monotonic HD counters (never reset on restore), padded/shuffled `/v1/restore` & `/v1/checkstate`, and 1,024-leaf `/v1/merkle/subtree` privacy sync |
| **Confirmation-Gated Atomic Melts** | `UNPAID -> PENDING / AWAITING_REFILL -> BROADCAST -> CONFIRMED / REFUNDED` | Nullifiers remain `PENDING` until `>= standard_confirmations` (6 blocks), with deterministic FSS-RBF `bump_tx` retry and anti-zombie self-spend before clean un-spend (Path A) or refund-note mint (Path B), safe even when `change == 0` |

---

## Workspace Crates

| Crate | Binaries | Responsibilities |
| --- | --- | --- |
| [`crates/scruple-cash-core`](crates/scruple-cash-core) | — | Scruple `devnet`/`testnet`/`mainnet` params & Bech32m (`dxsl`/`txsl`/`xsl`), `3M > 2N` BFT quorum validator, SQIsign L1 helpers, SIP-0002 BLAKE3 primitives, depth-28 Merkle tree, P2PK/HTLC locks, `scashA` binary codec, BIP-39 HD derivation & ChaCha20-Poly1305 hints, SIP-0003 sub-seeds (`xslsubA`), shared protocol types |
| [`crates/scruple-cash-zk`](crates/scruple-cash-zk) | — | Pure-Rust `suite_id = 0x01` full-BLAKE3-in-circuit Winterfell FRI STARK prover & verifier (`prove_swap_melt`, `verify_swap_melt`) |
| [`crates/scruple-mint-fed`](crates/scruple-mint-fed) | — | ACID `redb` federation engine, Hot/Cold `xsl2:` vault custody & `IsolatedHotSigner` circuit breaker, canonical Scruple L1 tx/FSS-RBF/QR builder, ML-DSA-65 BFT quorum & consensus clock, confirmation-gated melt state machine, Scruple L1 JSON-RPC client |
| [`crates/scruple-mint-api`](crates/scruple-mint-api) | `scruple-mint` | `axum` HTTP/JSON guardian gateway (`/v1/*`), parallel off-lock STARK pre-verification (`<= 64 KB` proof cap), per-IP rate limiting, background L1 sync & batched melt tasks |
| [`crates/scruple-cash-wallet`](crates/scruple-cash-wallet) | `scruple-cash` | Multi-federation wallet SDK & CLI with guardian failover, ML-DSA-65 root attestation & `3M > 2N` quorum enforcement, per-federation soft caps, mandatory swap-on-receipt, privacy-padded sync/restore, and cross-federation PQ HTLC swaps |
| [`crates/scruple-cash-ffi`](crates/scruple-cash-ffi) | `uniffi-bindgen` | Mozilla UniFFI bindings (`cdylib`/`staticlib`) exposing `scruple-cash-wallet` to mobile and JVM runtimes, backing the [Kotlin / Android SDK (`sdk/kotlin`)](sdk/kotlin/README.md) |

> **Building a wallet or payment app?** See the complete [**Wallet Developer Integration Guide (`docs/WALLET_INTEGRATION.md`)**](docs/WALLET_INTEGRATION.md) for copy-pasteable Rust SDK snippets, full HTTP/JSON payloads, error codes, and privacy/security checklists.

---

## STARK Proving & Verification Benchmarks (`suite_id = 0x01`)

Measured in release mode (`cargo test --release -p scruple-cash-zk -- --nocapture --test-threads=1`), full in-circuit BLAKE3 AIR with depth-28 Merkle verification and `>= 100`-bit conjectured FRI security (all proofs stay within SIP-0002's `64 KiB` hard cap):

| Transaction Shape | Trace Rows | Prove Time | Verify Time | Proof Size |
| --- | ---: | ---: | ---: | ---: |
| 1-in, 0-out melt | `16,384` | `1,267.6 ms` | `2.62 ms` | `55,121 B` (`53.8 KB`) |
| 1-in, 1-out swap | `16,384` | `1,259.8 ms` | `1.51 ms` | `55,953 B` (`54.6 KB`) |
| 1-in, 2-out cross-tree swap | `32,768` | `2,432.2 ms` | `2.55 ms` | `59,595 B` (`58.2 KB`) |
| 4-in, 4-out max (`> 2^63` carry) | `65,536` | `4,737.5 ms` | `2.36 ms` | `64,011 B` (`62.5 KB`) |

---

## Quickstart (Devnet, Testnet & Mainnet)

Build optimized release binaries (`target/release/scruple-mint` and `target/release/scruple-cash`):

```bash
cargo build --workspace --release
```

### 1. Local Devnet (`dxsl1...`, L1 RPC default `127.0.0.1:18332`)

Start a local `1-of-1` development mint connected to a local Scruple `devnet` node:

```bash
# Initialize devnet mint data directory (back up printed offline cold seed if testing refills)
./target/release/scruple-mint \
  --network devnet \
  --mode single \
  --data-dir ./devnet-mint \
  --bind 127.0.0.1:3338 \
  init-federation

# Serve HTTP gateway + background L1 deposit sync & melt batcher
./target/release/scruple-mint \
  --network devnet \
  --data-dir ./devnet-mint \
  --rpc-url http://127.0.0.1:18332 \
  --rpc-cookie ~/.scruple/devnet/.cookie \
  --bind 127.0.0.1:3338 \
  serve
```

Run an end-to-end flow with `scruple-cash` on `devnet`:

```bash
# 1. Initialize 24-word BIP-39 wallet (back up the printed mnemonic)
./target/release/scruple-cash --network devnet --wallet-dir ./alice-wallet init

# 2. Join the mint (verifies network, federation_id, quorum safety, and ML-DSA-65 attestation)
./target/release/scruple-cash --network devnet --wallet-dir ./alice-wallet \
  join http://127.0.0.1:3338

# 3. Request an L1 dxsl1z... deposit quote (replace <FED_ID> with 64-hex federation_id)
./target/release/scruple-cash --network devnet --wallet-dir ./alice-wallet \
  mint-quote --fed-id <FED_ID> --amount 100000000

# 4. Pay the dxsl1z... address on Scruple Devnet, then mint eCash notes
./target/release/scruple-cash --network devnet --wallet-dir ./alice-wallet \
  mint --fed-id <FED_ID> --quote-id <QUOTE_ID> --wait

# 5. Send an exact 25,000-grain scashA... bearer note (generates real STARK /v1/swap)
./target/release/scruple-cash --network devnet --wallet-dir ./alice-wallet \
  send --fed-id <FED_ID> --amount 25000 --memo "devnet-coffee"

# 6. Receiver immediately swaps on receipt into a fresh seed-derived note
./target/release/scruple-cash --network devnet --wallet-dir ./bob-wallet \
  receive "scashA..."

# 7. Melt eCash back to a Scruple Devnet Bech32m address (>= 5,000 grains DUST_FLOOR)
./target/release/scruple-cash --network devnet --wallet-dir ./bob-wallet \
  melt --fed-id <FED_ID> --address dxsl1p... --amount 20000 --speed batched

# 8. Check confirmation-gated melt status or restore unspent notes from 24-word seed
./target/release/scruple-cash --network devnet --wallet-dir ./bob-wallet \
  melt-status --fed-id <FED_ID> --quote-id <MELT_QUOTE_ID>

./target/release/scruple-cash --network devnet --wallet-dir ./bob-restored \
  restore --mnemonic "word1 word2 ... word24" --federations http://127.0.0.1:3338
```

### 2. Mainnet (`xsl1...`, RPC `127.0.0.1:18332`) & Testnet (`txsl1...`, RPC `127.0.0.1:28332`)

> **Deploying on Mainnet or across 4–7+ independent servers?** Follow the step-by-step [**Multi-Server Distributed BFT Operator Guide (`docs/MULTI_SERVER_FEDERATION.md`)**](docs/MULTI_SERVER_FEDERATION.md) (`init-guardian` -> `assemble-federation` -> `serve --peer-bind <WIREGUARD_IP>:8081`) with `--network mainnet` (or `--network testnet`). Never use single-host `init-federation` for a production Mainnet federation.

For a quick single-host Testnet sandbox (`3-of-4` tiered Hot/Cold `txsl1z...`, cold seeds never written to online disk; air-gapped refills export `xslms1:p:` QR payloads compatible with Scruple's offline multisig signer):

```bash
./target/release/scruple-mint \
  --network testnet \
  --mode federated \
  --guardians 4 \
  --threshold 3 \
  --hot-cap 50000000000 \
  --hourly-limit 5000000000 \
  --daily-limit 25000000000 \
  --data-dir ./testnet-mint \
  --bind 127.0.0.1:3338 \
  init-federation --public-url https://g1.testnet.example.com --cold-pool-size 1000

./target/release/scruple-mint \
  --network testnet \
  --data-dir ./testnet-mint \
  --rpc-url http://127.0.0.1:28332 \
  --rpc-cookie ~/.scruple/testnet/.cookie \
  --bind 127.0.0.1:3338 \
  serve --trust-forwarded-for --client-ip-header cf-connecting-ip

# Export an air-gapped Cold Reserve -> Hot Payout Pool refill transaction (JSON + xslms1:p: QR)
./target/release/scruple-mint \
  --network testnet \
  --data-dir ./testnet-mint \
  export-refill --amount 10000000000 --out ./testnet-refill.json

# Wallet joining a multi-guardian testnet federation (automatic failover across guardian URLs)
./target/release/scruple-cash --network testnet --wallet-dir ./testnet-wallet \
  join https://g1.testnet.example.com https://g2.testnet.example.com https://g3.testnet.example.com https://g4.testnet.example.com
```

### 3. Post-Quantum Cross-Federation HTLC Swaps

```bash
# Receiver generates a BLAKE3 HTLC invoice (saves 32-byte preimage locally)
./target/release/scruple-cash --network testnet --wallet-dir ./bob-wallet \
  htlc-create --invoice --amount 10000

# Sender locks an HTLC scashA... note evaluated strictly against BFT epoch_timestamp
./target/release/scruple-cash --network testnet --wallet-dir ./alice-wallet \
  htlc-create --fed-id <FED_ID> --amount 10000 \
  --htlc-digest <HTLC_DIGEST_HEX> --receiver-pk <BOB_SQISIGN_PK_166_HEX> --locktime-secs 600

# Receiver claims with preimage + SQIsign signature (or sender calls `htlc-refund` after locktime)
./target/release/scruple-cash --network testnet --wallet-dir ./bob-wallet \
  htlc-claim "scashA..." --preimage <PREIMAGE_HEX>
```

---

## Security Model & Transport Deployment

- **BFT Quorum-Intersection Invariant (`3M > 2N`):** Federated mints enforce strictly `3M > 2N` (`M >= floor(2N/3) + 1`, `2 <= N <= 15`) across guardian initialization, `GuardianQuorum`, `compute_federation_id`, and `Wallet::join_federation` so `<= f` Byzantine guardians can never split quorums and double-spend. Unsafe quorums (`2-of-3`, `2-of-4`, `3-of-5`, `4-of-7`, `1-of-5`) are unconditionally rejected.
- **Hot/Cold Tiered Custody & Conservation Auditing:** Under `<= f` Byzantine faults, BFT consensus + `IsolatedHotSigner` rate limits & conservation invariants prevent unbacked issuance and unauthorized outflows. Under `>= M` colluding guardians, public `cold_vault_addrs` / `hot_pool_addrs` + signed epoch roots provide cryptographic detection rather than prevention — wallets enforce configurable per-federation soft balance caps.
- **Transport Deployment (`https://` Wallet + Pure-Rust Gateway):** `scruple-cash` natively supports **`https://`** (TLS 1.3 via `rustls` + Mozilla WebPKI roots, working out of the box with Cloudflare Tunnel, Caddy, and Nginx HTTPS while still allowing `http://127.0.0.1:...` for local Devnet). Meanwhile, the protocol and server crates (`scruple-cash-core`, `scruple-cash-zk`, `scruple-mint-fed`, `scruple-mint-api`) remain **100% pure Rust** with zero `ring`/`openssl`/C deps — front `scruple-mint` with **Cloudflare Tunnel**, a **TLS 1.3 (`X25519MLKEM768`) reverse proxy** (Caddy, Nginx, Envoy), or a **Tor `.onion` hidden service**, enabling `--trust-forwarded-for` only behind a trusted proxy.

---

## Testing & Verification

```bash
# Format check
cargo fmt --all -- --check

# Strict zero-warning Clippy lint across all workspace targets
cargo clippy --workspace --all-targets -- -D warnings

# Run the full workspace test suite in release mode (real STARK proofs & live HTTP e2e tests)
cargo test --workspace --release
```

---

## Documentation, Community & Related Repositories

- **Multi-Server Distributed BFT Operator Guide (`v0.2`):** [`docs/MULTI_SERVER_FEDERATION.md`](docs/MULTI_SERVER_FEDERATION.md)
- **Wallet Developer Integration Guide:** [`docs/WALLET_INTEGRATION.md`](docs/WALLET_INTEGRATION.md)
- **Security & Vulnerability Disclosure:** [`SECURITY.md`](SECURITY.md)
- **Contributing Guidelines:** [`CONTRIBUTING.md`](CONTRIBUTING.md)
- **Code of Conduct:** [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
- **License:** [`LICENSE`](LICENSE) (MIT)
- **Scruple L1 Node & Wallet:** [`scruple-money/scruple`](https://github.com/scruple-money/scruple)
- **Scruple Improvement Proposals (SIP-0002):** [`scruple-money/sips`](https://github.com/scruple-money/sips)
