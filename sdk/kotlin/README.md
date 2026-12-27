# Scruple eCash Kotlin SDK (`Android` + `JVM`)

High-level, coroutine-native, reactive Kotlin SDK for **SIP-0002 v1.1 100% Post-Quantum Federated Scruple eCash**, backed by the pure-Rust [`scruple-cash-wallet`](../../crates/scruple-cash-wallet) engine via Mozilla UniFFI.

Every cryptographic primitive — **Winterfell FRI STARK proofs**, **SQIsign Round-3 Level 1**, **NIST FIPS-204 ML-DSA-65 quorum attestations**, **depth-28 BLAKE3 Merkle subtrees**, and **Argon2id + ChaCha20-Poly1305 encrypted persistence** — runs in native Rust with zero C/C++ build dependencies and zero classical elliptic curves.

---

## Modules

| Module | Artifact | Target | What it provides |
| --- | --- | --- | --- |
| `:scruple-cash-core` | `money.scruple:scruple-cash-core` | JVM + shared Kotlin | `ScrupleWallet`, `ScruplePreparedReceiver`, live `StateFlow<WalletSnapshot>`, `Grains` exact currency type, `watchMintQuote` / `watchMelt` `Flow`s, `ScrupleToken` / `ScrupleAddress` / `ScrupleMnemonic` / `ScrupleSubSeed` offline helpers, SIP-0003 sub-seed wallets, SIP-0002 prepared receive secrets, sealed `ScrupleError` hierarchy, UniFFI bindings |
| `:scruple-cash-android` | `money.scruple:scruple-cash-android` | Android AAR (`minSdk 24+`) | Everything in `:scruple-cash-core` + `ScrupleAndroidWallet` (app-private `filesDir` + automatic hardware-backed **Android Keystore AES-256-GCM** encryption) + bundled `jniLibs` (`arm64-v8a`, `armeabi-v7a`, `x86_64`) |

---

## 5-Minute Android Wallet Example (Jetpack Compose)

```kotlin
import android.content.Context
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import kotlinx.coroutines.flow.collect
import money.scruple.ecash.*
import money.scruple.ecash.android.ScrupleAndroidWallet

// 1. Open or create a Keystore-encrypted wallet in one line (safe on Main dispatcher).
//    Do this once and share the wallet, because only one copy can be open at a time.
val startup = ScrupleAndroidWallet.openOrCreate(
    context = appContext,
    network = ScrupleNetwork.TESTNET,
)
val wallet = startup.wallet
if (startup is OpenOrCreateResult.Created) {
    // Show startup.mnemonic to the user for offline 24-word backup!
}

// 2. Join a federation (enforces network, 3M > 2N quorum, federation_id & ML-DSA-65 sigs)
if (!wallet.state.value.hasJoinedFederations) {
    wallet.joinFederation("https://g1.testnet.example.com")
}

// 3. Drive Jetpack Compose UI directly from live reactive StateFlow
//    val state by wallet.state.collectAsState()
//    Text(state.totalUnspent.formatXsl())  // e.g. "0.25 XSL"

// 4. Deposit XSL from L1 -> eCash with real-time confirmation Flow
val quote = wallet.requestMintQuote("0.5".xsl)
// Show quote.address (txsl1z...) as QR code, then watch & auto-mint:
wallet.watchMintQuote(quote.quoteId).collect { progress ->
    when (progress) {
        is MintProgress.WaitingForPayment -> showStatus("Send 0.5 XSL to ${quote.address}")
        is MintProgress.Confirming -> showStatus("${progress.confirmations}/${progress.requiredConfirmations} confirmations")
        is MintProgress.Minted -> showStatus("Minted ${progress.receipt.note.amount.formatXsl()}!")
        else -> Unit
    }
}

// 5. Send a portable `scashA...` bearer note (off-thread STARK proof)
val sent = wallet.send(amount = 25_000.grains, memo = "coffee")
shareQrOrClipboard(sent.token) // "scashA..."

// 6. Inspect & receive an incoming `scashA...` token (mandatory swap-on-receipt!)
val preview = ScrupleToken.inspect(scannedQr) // offline checksum + amount check
val received = wallet.receive(scannedQr)      // swaps into receiver's HD seed note

// 7. Withdraw (melt) back to a Scruple L1 address with confirmation-atomic Flow
val meltSub = wallet.melt(
    address = "txsl1p...",
    amount = 50_000.grains,
    speed = MeltSpeed.BATCHED,
)
wallet.watchMelt(meltSub.quote.quoteId).collect { progress ->
    when (progress) {
        is MeltProgress.Confirmed -> showStatus("Confirmed! txid=${progress.l1Txid}")
        is MeltProgress.Refunded -> showStatus("Safely refunded (zero lost funds)")
        else -> Unit
    }
}
```

---

## Building Native Libraries & Artifacts

From the `scruple-mint` repository root:

```bash
# 1. Build host JVM library + regenerate UniFFI Kotlin bindings
./sdk/kotlin/scripts/build-native.sh jvm --release

# 2. Cross-compile Android ABIs (arm64-v8a, armeabi-v7a, x86_64) into jniLibs/
#    Auto-detects ANDROID_NDK_HOME or ~/Android/Sdk/ndk/*
./sdk/kotlin/scripts/build-native.sh android --release

# Or build both JVM and Android in one step:
./sdk/kotlin/scripts/build-native.sh all --release
```

Then run JVM tests or assemble the Android AAR:

```bash
cd sdk/kotlin

# Run JVM integration tests against the compiled Rust FFI library
./gradlew :scruple-cash-core:test

# Assemble Android AAR (sdk/kotlin/scruple-cash-android/build/outputs/aar/)
./gradlew :scruple-cash-android:assembleRelease

# Publish to local Maven (~/.m2/repository) for immediate use in Android/JVM apps
./gradlew publishToMavenLocal
```

### Using from Local Maven in an Android App

In your Android app's `settings.gradle.kts`, add `mavenLocal()`, then in `app/build.gradle.kts`:

```kotlin
dependencies {
    implementation("money.scruple:scruple-cash-android:0.2.0")
}
```

---

## API Highlights

- **`Grains` value class**: Exact 64-bit integer arithmetic (`1 XSL = 100,000,000 grains`, `DUST_FLOOR = 5,000 grains`), extension syntax (`50_000.grains`, `"0.25".xsl`), zero floating-point rounding bugs.
- **Single- & Multi-Federation Ergonomics**: Omit `federationId` when your wallet has joined one federation; pass `federationId` explicitly for multi-federation apps.
- **One Open Copy per Wallet**: A second copy would save its own older state over the first one's and could erase money, so opening a wallet that stays open somewhere else throws `WalletInUse` after 5 seconds. Keep one `ScrupleWallet` for your whole app, for example in your `Application` class, instead of opening one per screen. Call `close()` when you're done with it, and always before deleting or moving its folder. On Android, keeping out other processes needs a native library built with Rust 1.98 or newer, because older versions can't lock files there. A second copy in the same app is refused either way.
- **Typed Error Handling**: Catch `ScrupleError` and match exhaustively on `InsufficientBalance`, `SoftBalanceCapExceeded`, `NetworkMismatch`, `CryptoError`, `WalletInUse`, `ApiError`, `TransportError`, `InvalidFederation`, `InvalidAttestation`, etc.
- **Post-Quantum Locks & HTLCs**: `sendP2pk(...)`, `createHtlcInvoice(...)`, `createHtlcNote(...)`, `createHtlcSha256Note(...)` (locked to a Lightning payment hash), `claimHtlc(...)`, `refundHtlc(...)`, `checkHtlcPreimage(...)` (the preimage of a note you locked, once it's claimed, if `FederationInfo.htlcPreimageDisclosure` is true).
- **Automatic Crash Recovery**: Write-ahead records for sends, receives, mints, and melts are resumed automatically via `recoverPending()` (or `autoRecover = true` on `open` / `openOrCreate`).
- **24-Word Seed Restore**: `ScrupleWallet.restore(...)` / `ScrupleAndroidWallet.restore(...)` scans retired and active trees using privacy-padded `/v1/restore` + `/v1/checkstate` while preserving monotonic HD counters.
- **SIP-0003 Isolated Sub-Seed Wallets (`xslsubA...`)**: Provision secondary devices or headless agents from a primary wallet via `wallet.provisionNextSubSeed("tablet")` / `wallet.deriveSubSeedToken(1L)` (which persists active slot metadata and advances `next_subseed_index`, refusing `RETIRED`/`COMPROMISED` slots) or offline `ScrupleSubSeed.deriveFromMnemonic(mnemonic, 1L)`. On primary wallets imported/restored from existing words (`fromMnemonic` / `restore`), check `wallet.isSubSeedAllocationConfirmed()` and call `wallet.confirmNextSubSeedIndex(minNextIndex)` before calling `provisionNextSubSeed(...)` so existing sub-wallets on other devices never collide. Validate/inspect tokens without exposing raw seeds via `ScrupleSubSeed.inspect(token)`, initialize isolated sub-seed wallets via `ScrupleWallet.fromSubSeed(...)` / `ScrupleAndroidWallet.fromSubSeed(...)` (never storing the master 24-word mnemonic, refusing nested sub-seed derivation), and recover slots via `restoreFromSubSeed(...)` or `restoreSubSeedFromMnemonic(...)`. Check `wallet.isSubSeed`, `wallet.subseedIndex`, and `wallet.mnemonicOrNull()` when supporting both primary and sub-seed wallets.
- **Seedless Bearer Receive (SIP-0002 §3.6 Prepared Receive Secrets)**: For wallets keeping their seed behind biometrics, call `wallet.prepareReceiveSecrets(targetCount = 8)` while unlocked and store the bundle in a separate `ScruplePreparedReceiver` (`ScrupleAndroidWallet.openPreparedReceiver(context, network)` uses an isolated directory and non-biometric Keystore key). Incoming plain bearer `scashA...` tokens can then be swapped immediately via `receiver.receive(token)` without unlocking the seed (throwing `ScrupleError.UnlockRequired` with `LOCKED_TOKEN`, `TREE_ROTATED`, or `POOL_EXHAUSTED` when unlock is needed). On restart, `receiver.recoverPending()` retries interrupted WAL swaps idempotently, recovers committed outputs via `/v1/restore` if the server idempotency cache was evicted, and automatically cleans up dead WAL entries whose incoming tokens were spent elsewhere (reporting them in `abandonedKeys` while keeping counters permanently consumed); callers can also inspect `receiver.pendingReceiveKeys()` and call `receiver.abandonPending(pendingKey, force = false)`. On next unlock, call `wallet.importFromPreparedReceiver(receiver)` to cryptographically verify and import received notes, then refill the pool. **Security note:** A prepared receive secret remains the bearer spend secret of the note received into it even after verified import into `ScrupleWallet`, until that note is spent or rotated.
