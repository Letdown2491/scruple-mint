# Multi-Server Distributed BFT Federation Operator Guide (`v0.2`)

> [!WARNING]
> **EXPERIMENTAL, UNAUDITED SOFTWARE — USE WITH CAUTION ON MAINNET!**
>
> `scruple-mint` v0.2 supports true multi-server distributed BFT consensus and single-key partial `xsl2:` multisig signing on **Scruple Mainnet (`--network mainnet`)**, **Testnet (`--network testnet`)**, and **Devnet (`--network devnet`)**, but has **NOT** yet undergone independent cryptographic or security audits.
>
> **There is real risk of loss of funds.** When operating on Mainnet, enforce conservative `--hot-cap`, `--hourly-limit`, and `--daily-limit` guardrails, keep Cold Reserve seeds strictly air-gapped, and do not custody more `XSL` than operators and users are willing to risk.

This guide walks **4 to 7 independent guardian operators** (`3-of-4` for `f = 1` or `5-of-7` for `f = 2`, strictly enforcing **`3M > 2N`**) through deploying a true multi-server Scruple eCash federation where:

- Every guardian runs on **its own independent server**, connected to **its own local Scruple L1 full node** (zero single trusted RPC).
- Each server stores **ONLY its own 1 Hot SQIsign key + 1 ML-DSA-65 BFT key** (`local_guardian_key.json`, mode `0600`) and its own local `redb` database. **Zero** other guardians' private keys—and **zero** Cold Reserve private seeds—ever exist on any online server.
- All state transitions (`mint-quote`, `confirm-deposit`, `mint`, `swap`, `melt-quote`, `melt`, batched `xsl2:` payouts, clock updates) commit through **2-phase ML-DSA-65 BFT consensus** (`Prepare` -> `Commit` -> `$M$-of-$N$` `CommitQc`) with durable `redb` equivocation locks (`BFT_LOCK_TABLE`) and replicated commit logs (`BFT_LOG_TABLE`).
- L1 `xsl2:` melt payouts are co-signed by **`>= M` guardians independently producing 176-byte SQIsign partial signatures** over `/internal/v1/bft/melt-sig` before canonical `TxAuth::Multisig` assembly.

---

## Network Topology & Prerequisites

Each guardian server needs:
1. A local synced **Scruple L1 full node** (Mainnet: `scruple node --rpc 127.0.0.1:18332`; Testnet: `scruple node --network testnet --rpc 127.0.0.1:28332`).
2. The compiled release binary (`cargo build --release --bin scruple-mint`).
3. Two network interfaces:
   - **Public client endpoint (`--bind 127.0.0.1:8080`):** Fronted by **Cloudflare Tunnel**, **Caddy**, or **Nginx** terminating HTTPS (TLS 1.3). Serves `/`, `/v1/*`, and `/v1/reserves` to `scruple-cash` wallets and browsers.
   - **Private guardian mesh (`--peer-bind <WIREGUARD_IP>:8081`):** Bound strictly to a private **WireGuard** or **Tailscale** IP (never exposed publicly). Serves ML-DSA-65 authenticated `/internal/v1/bft/*` peer-to-peer BFT traffic (`prepare`, `commit`, `commit-qc`, `forward`, `view-change`, `log`, `deposit-obs`, `tx-obs`, `melt-sig`, `clock-sample`).

### Choosing a BFT-Safe Quorum (`3M > 2N`)

| Fault Tolerance ($f$) | Guardians ($N$) | Minimum Safe Threshold ($M$) | Recommended? |
| --- | :---: | :---: | --- |
| `f = 1` | `4` | **`3-of-4`** | Great for Testnet & small federations |
| `f = 2` | `7` | **`5-of-7`** | Recommended target geometry |
| `f = 3` | `10` | **`7-of-10`** | High-redundancy federations |
| `f = 4` | `13` | **`9-of-13`** | Fits Scruple's `MAX_MULTISIG_KEYS = 15` |

> Unsafe quorums (`2-of-3`, `2-of-4`, `3-of-5`, `4-of-7`, `1-of-5`) are **unconditionally rejected** by `assemble-federation`, `GuardianQuorum`, and `scruple-cash join`.

---

## Step 1: Independent Per-Guardian Key Generation (`init-guardian`)

Agree out-of-band on each operator's unique `--guardian-id` (`1..=N` or `0..=N-1`), `--cold-hd-count`, and `--hot-hd-count` (use matching HD pool sizes across all operators, e.g., `256` or `1000`).

**Each operator runs `init-guardian` privately on their own server.** Example for a `3-of-4` Mainnet federation (`10.10.0.1`..`10.10.0.4` on WireGuard; swap `--network mainnet` -> `--network testnet`, RPC port `18332` -> `28332`, and your testnet RPC cookie path when staging on Testnet):

### Guardian 1 (`10.10.0.1`)
```bash
./target/release/scruple-mint \
  --network mainnet \
  --data-dir /var/lib/scruple-mint/g1 \
  init-guardian \
  --guardian-id 1 \
  --name "guardian-alpha" \
  --api-url https://g1.example.com \
  --peer-url http://10.10.0.1:8081 \
  --cold-hd-count 256 \
  --hot-hd-count 256 \
  --public-out ./guardian-public-1.json
```

### Guardian 2 (`10.10.0.2`)
```bash
./target/release/scruple-mint \
  --network mainnet \
  --data-dir /var/lib/scruple-mint/g2 \
  init-guardian \
  --guardian-id 2 \
  --name "guardian-beta" \
  --api-url https://g2.example.com \
  --peer-url http://10.10.0.2:8081 \
  --cold-hd-count 256 \
  --hot-hd-count 256 \
  --public-out ./guardian-public-2.json
```

*(Guardians 3 and 4 run the same command with `--guardian-id 3` / `4`, their own `--name`, `--api-url`, `--peer-url http://10.10.0.3:8081` / `10.10.0.4:8081`, and `--public-out ./guardian-public-3.json` / `4.json`.)*

**What `init-guardian` does:**
1. Generates 3 fresh post-quantum keys locally: an offline **Cold Reserve SQIsign seed**, an online **Hot Pool SQIsign seed**, and an online **ML-DSA-65 BFT keypair**.
2. Writes **ONLY** the online Hot + ML-DSA-65 private keys into `<data-dir>/local_guardian_key.json` (mode `0600`).
3. Prints `cold_master_seed_once_hex` (64 bytes) **ONCE to stdout** and **NEVER writes the Cold seed to online disk**. Write it down / store it strictly offline!
4. Exports `./guardian-public-<id>.json` (`GuardianPublicBundle`, containing **only public keys** and pre-derived Cold/Hot public key batches).

**Exchange ONLY the `guardian-public-<id>.json` files** with the other `N - 1` operators. **Never share `local_guardian_key.json` or `cold_master_seed_once_hex`!**

---

## Step 2: Assemble Identical `federation.json` on Every Server (`assemble-federation`)

Once every operator has all `N` public bundle files (`guardian-public-1.json` .. `guardian-public-4.json`), **every operator runs `assemble-federation` with identical `--network`, `--threshold`, `--hot-cap`, `--hourly-limit`, `--daily-limit`, and any custom `--standard-confirmations` or `--max-total-deposits`**:

```bash
# Run on Guardian 1 (replace --data-dir with /var/lib/scruple-mint/g2..g4 on each peer)
./target/release/scruple-mint \
  --network mainnet \
  --data-dir /var/lib/scruple-mint/g1 \
  --threshold 3 \
  --hot-cap 50000000000 \
  --hourly-limit 5000000000 \
  --daily-limit 25000000000 \
  assemble-federation \
  --standard-confirmations 24 \
  --max-total-deposits 50000000000 \
  --public-files \
    ./guardian-public-1.json \
    ./guardian-public-2.json \
    ./guardian-public-3.json \
    ./guardian-public-4.json
```

*(Omit `--standard-confirmations` to use the network default of `6` on Mainnet/Testnet or `2` on Devnet; omit `--max-total-deposits` for no total deposit cap. When set, `max_total_deposits_grains` is advertised in `GET /v1/info` and enforced as a soft cap at mint-quote creation time across all guardians while still crediting late payments and overpayments so arrived coins are never stranded.)*

**Out-of-Band Verification (Mandatory Before Starting):**
`assemble-federation` validates `3M > 2N`, validates every guardian's SQIsign supersingular curves and unique IDs, checks that `<data-dir>/local_guardian_key.json` matches one of the bundles, writes `<data-dir>/federation.json` (`"distributed": true`), and prints:
- `federation_id`
- `policy_fingerprint` (canonical BLAKE3 hash of confirmations, limits, deposit cap, fees, and hot signer policy — does not alter `federation_id`)
- `cold_vault_address` (`xsl1z...` on Mainnet, `txsl1z...` on Testnet)
- `hot_pool_address` (`xsl1z...` on Mainnet, `txsl1z...` on Testnet)

All `N` operators **MUST confirm out-of-band** (video call / signed chat) that `federation_id`, `policy_fingerprint`, `cold_vault_address`, and `hot_pool_address` match **bit-for-bit** across every server! (`policy_fingerprint` is also printed in `scruple-mint status` and on `scruple-mint serve` startup.)

*(Note: `init-federation`, `init-guardian` and `assemble-federation` refuse to touch a data directory that already holds federation files unless `--force` is passed. Even then, `--force` never deletes anything: it moves the old files, and `init-guardian`'s old `--public-out` file, into a `replaced-<unix time>/` folder inside the data directory and prints that folder as `replaced_files_dir`. Once a federation has been started, `--force` refuses to replace it, even to re-assemble the same guardians with a new policy, because its keys may guard funds and replaying its log under a different policy can fail. Change policy through `gov` instead, or move to a new federation with `enter-migrating`.)*

---

## Step 3: Start All Guardian Daemons (`serve --bind ... --peer-bind ...`)

On each guardian server, start `scruple-mint serve` pointing at that server's **own local Scruple L1 full node**, separating the public client API (`--bind 127.0.0.1:8080`) from the private WireGuard peer BFT mesh (`--peer-bind <WIREGUARD_IP>:8081`):

```bash
# Example on Guardian 1 (10.10.0.1 on WireGuard, Mainnet RPC 127.0.0.1:18332):
./target/release/scruple-mint \
  --network mainnet \
  --data-dir /var/lib/scruple-mint/g1 \
  --rpc-url http://127.0.0.1:18332 \
  --rpc-cookie ~/.scruple/.cookie \
  --bind 127.0.0.1:8080 \
  serve \
  --peer-bind 10.10.0.1:8081 \
  --l1-sync-interval-secs 10 \
  --melt-batch-interval-secs 120 \
  --trust-forwarded-for \
  --trusted-proxy-ips 127.0.0.0/8,::1/128 \
  --client-ip-header cf-connecting-ip
```

`scruple-mint serve` automatically detects `"distributed": true` in `federation.json`, loads ONLY `local_guardian_key.json`, mounts public routes (`/`, `/health`, `/v1/*`, `/v1/reserves`) on `--bind 127.0.0.1:8080`, and isolates all authenticated `/internal/v1/bft/*` peer routes onto `--peer-bind 10.10.0.1:8081`. Behind Nginx/Caddy instead of Cloudflare Tunnel, use `--client-ip-header x-real-ip` (or omit `--client-ip-header` if the proxy appends to `X-Forwarded-For` and `--trusted-proxy-hops` matches your hop count).

### Fronting `--bind 127.0.0.1:8080` with HTTPS

- **Cloudflare Tunnel (`cloudflared`):** Point `https://g1.example.com` -> `http://127.0.0.1:8080`. Enable **Always Use HTTPS** (301/308 redirect from port 80) and **HSTS** (`Strict-Transport-Security`) in Cloudflare SSL/TLS settings so cleartext `http://` requests are never served. Clients and upstream proxies must not inject `CF-Connecting-IP` headers (Cloudflare rejects client-supplied `CF-Connecting-IP` with `403` to prevent rate-limit key spoofing). For defense-in-depth on shared loopback hosts, pass `--proxy-secret-file` (or `SCRUPLE_PROXY_SECRET`) so forwarded IP headers are ignored unless the proxy presents the matching secret header (`X-Scruple-Proxy-Secret` by default). In `/etc/systemd/system/cloudflared-mint.service`, **never** use `PartOf=scruple-mint.service` or `Requires=scruple-mint.service` with `Restart=on-failure` (stopping `scruple-mint` stops the tunnel cleanly with exit `0`, leaving Cloudflare returning HTTP `530` / error `1033`); use `After=network-online.target scruple-mint.service`, `Wants=network-online.target scruple-mint.service`, `Restart=always`, `RestartSec=2s`, and `StartLimitIntervalSec=0`.
- **Caddy:**
  ```caddyfile
  g1.example.com {
      header Strict-Transport-Security "max-age=31536000; includeSubDomains"
      reverse_proxy 127.0.0.1:8080
  }
  ```
- **Firewall rule:** Allow TCP `8081` **strictly** on your WireGuard/Tailscale interface (`wg0` / `tailscale0`) from the other `N - 1` guardian peers; block TCP `8081` on public interfaces.

### Connecting Wallets with Automatic Multi-Guardian Failover

Users join the federation by listing all `N` public guardian URLs:

```bash
./target/release/scruple-cash --network mainnet --wallet-dir ./alice-wallet \
  join \
    https://g1.example.com \
    https://g2.example.com \
    https://g3.example.com \
    https://g4.example.com
```

Wallets automatically verify `3M > 2N`, `federation_id`, and `$M$-of-$N$` ML-DSA-65 root attestations across the federation and seamlessly fail over if any guardian gateway goes offline.

---

## Step 4: Sizing `--hot-cap`, Air-Gapped Refills & Offline Failover

### Practical `--hot-cap` Guidance

Every deposit quote checks whether the Hot Payout Pool balance is below `--hot-cap`:
- While Hot Pool `< --hot-cap`, incoming deposits route directly to the Hot Payout Pool (`xsl2:` M-of-N across online Hot keys) so melts pay out automatically without manual intervention.
- Once Hot Pool `>= --hot-cap`, all new deposit quotes automatically route directly to the **air-gapped Cold Reserve Vault** (whose private seeds never exist on any server).

**Practical sizing recommendation:**
- **Small / medium TVL-capped federations (e.g., community pocket-change or Testnet mints):** Size `--hot-cap` generously (e.g., matching your intended federation TVL cap such as `500 XSL = 50,000,000,000` grains, paired with conservative `--hourly-limit` and `--daily-limit` circuit breakers). That keeps day-to-day melts 100% automated with zero manual Cold refills while still requiring `M` independent servers to co-sign every L1 transaction.
- **Large federations:** Keep `--hot-cap` around `5–10%` of total TVL (12–24 hours of melt volume) so 90–95% of reserves overflow directly into air-gapped Cold storage. When a withdrawal surge temporarily puts melts into `AWAITING_REFILL`, any guardian exports an unsigned Cold -> Hot refill package **read-only** (works while `scruple-mint serve` is running; never opens `federation.redb` or mutates `next_batch_seq`):
  ```bash
  # 1. Export unsigned refill package on any online guardian (read-only against federation.json + local L1 RPC)
  ./target/release/scruple-mint \
    --network mainnet \
    --data-dir /var/lib/scruple-mint/g1 \
    --rpc-url http://127.0.0.1:18332 \
    --rpc-cookie ~/.scruple/.cookie \
    export-refill --amount 10000000000 --out ./refill-tx.json

  # 2. Each of >= M operators signs OFFLINE on their air-gapped machine with their 64-byte hex
  #    `cold_master_seed_once_hex` (read from `--seed-file`, `SCRUPLE_COLD_SEED_HEX`, or stdin,
  #    never passed as a CLI argument). Copy the federation's public federation.json to the
  #    offline machine too: sign-refill refuses any refill that pays anything other than this
  #    federation's Hot Payout Pool and Cold Reserve change address, or whose fee exceeds
  #    500000 grains (override with --max-fee-grains). It prints the federation ID, every input,
  #    every output and the fee, then asks for confirmation on the terminal before reading the
  #    seed. Check the printed federation ID against the one recorded at setup: a tampered
  #    federation.json shows a different ID. Passing --federation-id makes that check automatic
  #    and refuses any other federation outright; --yes skips the prompt and requires it:
  ./target/release/scruple-mint sign-refill \
    --in ./refill-tx.json \
    --federation ./federation.json \
    --federation-id <FEDERATION_ID_HEX> \
    --out ./refill-sig-g1.json

  # 3. Combine >= M guardian-signed files offline into a ready-to-finalize PartialTx:
  ./target/release/scruple-mint combine-refill \
    --inputs ./refill-sig-g1.json ./refill-sig-g2.json ./refill-sig-g3.json \
    --out ./refill-combined.json

  # 4. Finalize, re-check the destinations and fee against <data-dir>/federation.json, verify all
  #    SQIsign signatures, and broadcast to L1 (pass --dry-run to inspect first):
  ./target/release/scruple-mint \
    --network mainnet \
    --data-dir /var/lib/scruple-mint/g1 \
    --rpc-url http://127.0.0.1:18332 \
    --rpc-cookie ~/.scruple/.cookie \
    broadcast-refill --in ./refill-combined.json
  ```

### Automatic Failover & Catch-Up When 1–2 Guardians Go Offline

With `3-of-4` (`f = 1`) or `5-of-7` (`f = 2`), up to $f$ guardians can crash, reboot, or lose connectivity simultaneously with **zero downtime**:

1. **Client Failover & Leader View Change:**
   - If a client hits a follower guardian, that guardian signs a `ForwardActionRequest` and forwards it to the current BFT leader.
   - If the current leader is offline or times out, followers automatically run **BFT View Change** (`/internal/v1/bft/view-change`) advancing `view` to the next online leader and completing 2-phase `Prepare` -> `Commit` -> `CommitQc` across the remaining `>= M` online guardians.
   - L1 deposit confirmation (`>= M` independent node observations) and batched L1 melts (`>= M` partial SQIsign signatures) continue smoothly as long as `>= M` guardians are online.
2. **Automatic Restart & Catch-Up Sync (`/internal/v1/bft/log`):**
   - When an offline guardian comes back online (`scruple-mint serve`), its background loop automatically queries peers' `GET /internal/v1/bft/log?from_seq=<local_seq + 1>`, cryptographically verifies every missed `$M$-of-$N$` `PrepareQc` + `CommitQc` ML-DSA-65 quorum certificate, and replays the exact committed `BftLogEntry` sequence into its local `redb` database.
   - Once caught up, its `anchor_root`, `leaf_count`, `SPENT_NULLIFIERS_TABLE`, and `epoch_seq` match the rest of the federation bit-for-bit, and it immediately resumes participating in consensus and partial SQIsign signing.

### Day-2 Operational & Distributed Governance Subcommands

In distributed mode, local state-mutating commands (`reset-circuit-breaker`, `reset-fast-confs`, `rotate-tree`, `prune-trees`, `enter-migrating`) are disabled so no single operator can diverge from consensus. Instead, `>= M` operators authorize governance actions out-of-band via **`scruple-mint gov`** (**sign -> combine -> submit**). No guardian key ever leaves its server, and none of the `gov` commands touch `federation.redb` (so they run live while `scruple-mint serve` is up).

A governance certificate stays valid until the federation's BFT `epoch_seq` passes its `--max-epoch-seq`, so a signed but unsubmitted certificate can be used later by whoever holds it. Keep the window short: read the current value from `bft_epoch_seq` in `GET /v1/info`, agree on a `--max-epoch-seq` a small margin above it, and sign a fresh certificate if it expires before submission. The consensus clock alone advances `epoch_seq` about once every 30 to 40 seconds, and every mint, swap and melt adds more, so a margin of 300 keeps a certificate usable for at most a few hours and less on a busy mint:

```bash
# Inspect local federation status, policy_fingerprint, BFT epoch_seq, and solvency snapshot
# (when `serve` is stopped; while live, query `GET /v1/info` and `GET /v1/reserves`)
curl -s https://g1.example.com/v1/info | jq .bft_epoch_seq
./target/release/scruple-mint --network mainnet --data-dir /var/lib/scruple-mint/g1 status

# Step 1 (Sign): Each of >= M operators signs the exact same action, --nonce, and --max-epoch-seq
# on their own server (available actions: reset-circuit-breaker, reset-fast-confs,
# force-rotate-tree, prune-tree --tree-id <ID>, enter-migrating --target-fed-id <HEX> --deadline-unix <TS>):
./target/release/scruple-mint --data-dir /var/lib/scruple-mint/g1 \
  gov sign --nonce 1 --max-epoch-seq <BFT_EPOCH_SEQ + 300> --out ./gov-g1.json \
  reset-circuit-breaker

# Step 2 (Combine): Anyone merges >= M signed bundles using only federation.json (no private keys):
./target/release/scruple-mint --data-dir /var/lib/scruple-mint/g1 \
  gov combine --inputs ./gov-g1.json ./gov-g2.json ./gov-g3.json --out ./gov-cert.json

# Step 3 (Submit): Any single guardian submits the combined certificate through `/internal/v1/bft/forward`:
./target/release/scruple-mint --data-dir /var/lib/scruple-mint/g1 \
  gov submit --in ./gov-cert.json

# Example: initiate 90-day guardian rotation migration into a successor federation_id:
./target/release/scruple-mint --data-dir /var/lib/scruple-mint/g1 \
  gov sign --nonce 2 --max-epoch-seq <BFT_EPOCH_SEQ + 300> --out ./mig-g1.json \
  enter-migrating --target-fed-id <NEW_FED_ID_64_HEX> --deadline-unix <UNIX_TS>
```

### Upgrading a Live Multi-Server Federation (Protocol / BFT Action Changes)

Whenever a release changes serialized `BftAction` variants, `MintQuote` / `MintRequest` fields, or consensus validation rules (such as owner-bound mint quotes and SQIsign `claim_sig` verification):

1. **Do NOT run a mixed-version BFT fleet for live minting:** Old and new guardians compute different `action_digest` values or enforce different validation rules (an unpatched quorum could still accept unauthenticated mints while patched guardians reject them).
2. **Drain & cutover procedure:**
   - Pause public mint ingress (`POST /v1/mint/quote/xsl` and `POST /v1/mint/xsl`) at the reverse proxy across all guardians and confirm no unclaimed `PAID` pre-upgrade quotes remain open.
   - Stop all $N$ guardians, deploy the upgraded `scruple-mint` binary on every guardian, and start all $N$ guardians together so the full quorum enforces the new consensus rules simultaneously.
   - Ship updated `scruple-cash` CLI / wallet SDK releases alongside the guardian rollout (`POST /v1/mint/quote/xsl` requires `claim_pubkey` and v2 guardian attestations).
3. **Legacy quote & historical log compatibility:**
   - Existing `redb` deposit records and historical pre-upgrade BFT epoch logs deserialize and replay cleanly (`#[serde(default)]`).
   - Already-`ISSUED` legacy quotes still serve their cached `MintResponse` on exact-hash idempotent retries, while any unissued `PAID` legacy quote (or future late L1 deposit arriving on a pre-upgrade `claim_pubkey: None` deposit address) fails closed with HTTP `401` (`1007 MINT_AUTH_FAILED`) to prevent unauthenticated theft and requires operator-assisted recovery.
