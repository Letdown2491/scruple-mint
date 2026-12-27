package money.scruple.ecash

import java.io.Closeable
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.isActive
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import money.scruple.ecash.ffi.FfiWallet
import money.scruple.ecash.ffi.createWallet
import money.scruple.ecash.ffi.openWallet
import money.scruple.ecash.ffi.restoreSubSeedWalletFromMnemonic
import money.scruple.ecash.ffi.restoreWallet
import money.scruple.ecash.ffi.restoreWalletFromSubSeed
import money.scruple.ecash.ffi.walletExists
import money.scruple.ecash.ffi.walletFromMnemonic
import money.scruple.ecash.ffi.walletFromSubSeed

/**
 * High-level, coroutine-native, reactive Kotlin SDK for SIP-0002 Post-Quantum Scruple eCash wallets.
 *
 * Wraps the pure-Rust `scruple-cash-wallet` engine (Winterfell FRI STARKs, SQIsign Round-3 Level 1,
 * NIST FIPS-204 ML-DSA-65 attestations, 1,024-leaf privacy subtrees, write-ahead crash recovery)
 * behind an ergonomic Kotlin API:
 *
 * - All disk crypto, network I/O, and STARK proving run off the calling thread (safe from Android Main).
 * - [state] exposes a live [StateFlow]<[WalletSnapshot]> automatically refreshed after every mutation.
 * - Single-federation wallets can omit `federationId`; multi-federation wallets can pass it explicitly.
 * - Only one copy of a wallet can be open at a time. Opening, creating or restoring one that stays
 *   open somewhere else throws [ScrupleError.WalletInUse] after 5 seconds. Share it, then [close] it.
 * - [watchMintQuote] and [watchMelt] stream real-time deposit & withdrawal progress as Kotlin [Flow]s.
 */
class ScrupleWallet private constructor(
    private val ffi: FfiWallet,
    initialSnapshot: WalletSnapshot,
) : Closeable {

    private val _state = MutableStateFlow(initialSnapshot)

    /** Reactive wallet state for Jetpack Compose (`collectAsState()`) or ViewModel observers. */
    val state: StateFlow<WalletSnapshot> = _state.asStateFlow()

    /** Active Scruple network (`MAINNET`, `TESTNET`, or `DEVNET`). */
    val network: ScrupleNetwork = ScrupleNetwork.fromFfi(ffi.network())

    /** This wallet's 83-byte SQIsign Round-3 Level 1 public key (166 lowercase hex chars). */
    val sqisignPubkeyHex: String = ffi.sqisignPubkeyHex()

    /** `true` if this wallet is backed by a SIP-0003 sub-seed instead of a 24-word mnemonic. */
    val isSubSeed: Boolean = ffi.isSubSeed()

    /** SIP-0003 child slot index (`>= 1`) for sub-seed wallets, or `null` for primary wallets. */
    val subseedIndex: Long? = ffi.subseedIndex()?.toLong()

    /** Refresh [state] from the underlying wallet store and return the latest [WalletSnapshot]. */
    suspend fun refresh(): WalletSnapshot {
        val snap = ffi.snapshot().toDomain()
        _state.value = snap
        return snap
    }

    private val closed = AtomicBoolean(false)

    /**
     * Refresh [state] after a call has worked. If the wallet was closed meanwhile there is nothing
     * to refresh, and failing here would hide the call's result, such as a send's token.
     */
    private suspend fun refreshAfterCall() {
        if (closed.get()) return
        try {
            refresh()
        } catch (e: IllegalStateException) {
            if (!closed.get()) throw e
        }
    }

    /**
     * HTLC notes need an offset above 0. `toULong()` turns a negative one into a huge number, and a
     * large enough negative gets past Rust's overflow check as a lock time far in the future.
     */
    private fun requirePositiveLocktimeOffset(locktimeOffsetSecs: Long) {
        if (locktimeOffsetSecs <= 0L) {
            throw ScrupleError.InvalidArgument("locktimeOffsetSecs must be greater than 0, got $locktimeOffsetSecs")
        }
    }

    /** P2PK notes also allow null or 0, which both mean the sender can't reclaim the note. */
    private fun requireNonNegativeLocktimeOffset(locktimeOffsetSecs: Long?) {
        if (locktimeOffsetSecs != null && locktimeOffsetSecs < 0L) {
            throw ScrupleError.InvalidArgument("locktimeOffsetSecs must not be negative, got $locktimeOffsetSecs")
        }
    }

    /**
     * Retrieve the 24-word BIP-39 recovery mnemonic for secure offline backup.
     * Throws [ScrupleError.InvalidArgument] on SIP-0003 sub-seed wallets (use [mnemonicOrNull]).
     */
    suspend fun mnemonic(): String = mapFfiErrors { ffi.mnemonic() }

    /** Return the 24-word BIP-39 mnemonic on primary wallets, or `null` on SIP-0003 sub-seed wallets. */
    suspend fun mnemonicOrNull(): String? = ffi.mnemonicOpt()

    /**
     * Return `true` if this primary wallet has confirmed its starting SIP-0003 slot index for
     * sequential provisioning ([provisionNextSubSeed]).
     *
     * Returns `true` on newly created primary wallets ([create]) and legacy pre-SIP-0003 wallet
     * files, `false` on primary wallets imported via [fromMnemonic] or restored via [restore]
     * until [confirmNextSubSeedIndex] is called, and `false` on sub-seed wallets.
     */
    suspend fun isSubSeedAllocationConfirmed(): Boolean = ffi.isSubseedAllocationConfirmed()

    /**
     * Confirm the starting SIP-0003 child slot index (`1..=4294967295`) for sequential
     * provisioning on a primary wallet, advancing `next_subseed_index` monotonically to at least
     * [minNextIndex] and persisting the confirmation.
     *
     * Returns the effective next sequential slot index (`>= minNextIndex`). Refuses `0`, negative,
     * and out-of-range indices, and refuses if this wallet is itself a sub-seed wallet.
     */
    suspend fun confirmNextSubSeedIndex(minNextIndex: Long): Long = mapFfiErrors {
        val index = requireValidSubSeedIndex(minNextIndex)
        ffi.confirmNextSubseedIndex(index).toLong()
    }

    /**
     * Deterministically derive a SIP-0003 `xslsubA...` provisioning token for child slot
     * [subseedIndex] (`1..=4294967295`), persisting active slot metadata and advancing
     * `next_subseed_index` so sequential provisioning never hands out the same slot twice.
     *
     * Re-exporting an already-`ACTIVE` slot is allowed. Refuses `0`, negative, and out-of-range
     * indices, refuses `RETIRED` or `COMPROMISED` slots, and refuses if this wallet is itself a
     * sub-seed wallet (enforcing SIP-0003 §3.2/§3.5 primary-only allocation).
     */
    suspend fun deriveSubSeedToken(subseedIndex: Long): String = mapFfiErrors {
        val index = requireValidSubSeedIndex(subseedIndex)
        ffi.deriveSubSeedToken(index)
    }

    /**
     * Allocate the next sequential SIP-0003 child slot (`1, 2, 3, ...`) from this primary wallet,
     * persist non-secret slot metadata, and return the [ProvisionedSubSeed].
     *
     * Refuses if this wallet is itself a sub-seed wallet, or if this primary wallet was imported or
     * restored from an existing 24-word mnemonic and [confirmNextSubSeedIndex] has not yet been
     * called.
     */
    suspend fun provisionNextSubSeed(label: String? = null): ProvisionedSubSeed = mapFfiErrors {
        ffi.provisionNextSubSeed(label).toDomain()
    }

    /** Return non-secret metadata for all SIP-0003 child slots provisioned from this primary wallet. */
    suspend fun provisionedSubSeeds(): List<ProvisionedSubSeedRecord> =
        ffi.provisionedSubseeds().map { it.toDomain() }

    /**
     * Record or update the status (`ACTIVE`, `RETIRED`, `COMPROMISED`) of a SIP-0003 child slot
     * on this primary wallet (SIP-0003 §3.5). Status transitions are strictly monotonic:
     * `RETIRED` and `COMPROMISED` slots cannot be reactivated, and `COMPROMISED` is permanent.
     */
    suspend fun setSubSeedStatus(
        subseedIndex: Long,
        status: SubSeedSlotStatus,
        label: String? = null,
    ): ProvisionedSubSeedRecord = mapFfiErrors {
        val index = requireValidSubSeedIndex(subseedIndex)
        ffi.setSubSeedStatus(index, status.toFfi(), label).toDomain()
    }

    /** Return current per-federation balances. */
    suspend fun balances(): List<FederationBalance> = ffi.balances().map { it.toDomain() }

    /** Return total unspent balance for a specific federation (or the sole joined federation). */
    suspend fun balance(federationId: String? = null): Grains = mapFfiErrors {
        val fedId = resolveFederationId(federationId)
        Grains.of(ffi.balanceForFederation(fedId))
    }

    /** Update the configurable per-federation soft balance cap. */
    suspend fun setSoftBalanceCap(cap: Grains, federationId: String? = null) = mapFfiErrors {
        val fedId = resolveFederationId(federationId)
        ffi.setSoftBalanceCap(fedId, cap.toULong())
        refreshAfterCall()
    }

    /** Highest ML-DSA-65 quorum-attested BFT consensus timestamp observed for a federation. */
    suspend fun attestedEpochTimestamp(federationId: String? = null): Long = mapFfiErrors {
        val fedId = resolveFederationId(federationId)
        ffi.attestedEpochTimestamp(fedId).toLong()
    }

    // -----------------------------------------------------------------------
    // Federation Management
    // -----------------------------------------------------------------------

    /** Join a federation using a single bootstrap guardian URL (auto-discovers all N guardians). */
    suspend fun joinFederation(
        guardianUrl: String,
        softBalanceCap: Grains? = null,
    ): FederationInfo = joinFederation(listOf(guardianUrl), softBalanceCap)

    /**
     * Join a federation using one or more bootstrap guardian URLs.
     * Enforces network match, normative `3M > 2N` quorum safety, deterministic `federation_id`,
     * and `M-of-N` ML-DSA-65 root attestation before persisting.
     */
    suspend fun joinFederation(
        bootstrapUrls: List<String>,
        softBalanceCap: Grains? = null,
    ): FederationInfo = mapFfiErrors {
        val info = ffi.joinFederation(bootstrapUrls, softBalanceCap?.toULong()).toDomain()
        refreshAfterCall()
        info
    }

    /** Refresh federation metadata, fee policy, retired trees, and ML-DSA-65 attested root. */
    suspend fun syncFederation(federationId: String? = null): FederationInfo = mapFfiErrors {
        val fedId = resolveFederationId(federationId)
        val info = ffi.syncFederation(fedId).toDomain()
        refreshAfterCall()
        info
    }

    /**
     * Sync metadata and reconcile note states across every joined federation.
     * Returns a map of `federationId -> Result<FederationInfo>` so one offline mint never blocks others.
     */
    suspend fun syncAllFederations(): Map<String, Result<FederationInfo>> {
        val fedIds = _state.value.federations.map { it.federationId }
        val results = LinkedHashMap<String, Result<FederationInfo>>(fedIds.size)
        for (fedId in fedIds) {
            results[fedId] = runCatching {
                mapFfiErrors {
                    ffi.syncNoteStates(fedId)
                    ffi.syncFederation(fedId).toDomain()
                }
            }
        }
        refreshAfterCall()
        return results
    }

    /** Reconcile local note states against the federation via privacy-padded `/v1/checkstate`. */
    suspend fun syncNoteStates(federationId: String? = null): Long = mapFfiErrors {
        val fedId = resolveFederationId(federationId)
        val changed = ffi.syncNoteStates(fedId).toLong()
        refreshAfterCall()
        changed
    }

    /** Migrate unspent notes from retired trees into the active tree via cross-tree STARK swap. */
    suspend fun migrateRetiredNotes(federationId: String? = null): Long = mapFfiErrors {
        val fedId = resolveFederationId(federationId)
        val count = ffi.migrateRetiredNotes(fedId).toLong()
        refreshAfterCall()
        count
    }

    // -----------------------------------------------------------------------
    // Deposit / Mint (Scruple L1 XSL -> eCash)
    // -----------------------------------------------------------------------

    /** Request an L1 `xsl2:` multisig deposit quote to mint eCash. */
    suspend fun requestMintQuote(
        amount: Grains,
        federationId: String? = null,
    ): MintQuote = mapFfiErrors {
        val fedId = resolveFederationId(federationId)
        val quote = ffi.mintQuote(fedId, amount.toULong()).toDomain()
        refreshAfterCall()
        quote
    }

    /** Poll an L1 deposit quote, verifying its `M-of-N` ML-DSA-65 guardian signatures. */
    suspend fun pollMintQuote(
        quoteId: String,
        federationId: String? = null,
    ): MintQuote = mapFfiErrors {
        val fedId = resolveFederationId(federationId)
        val quote = ffi.pollMintQuote(fedId, quoteId).toDomain()
        refreshAfterCall()
        quote
    }

    /** Claim eCash notes for a `PAID` deposit quote (zero STARK required; idempotent). */
    suspend fun mint(
        quoteId: String,
        federationId: String? = null,
    ): MintReceipt = mapFfiErrors {
        val fedId = resolveFederationId(federationId)
        val receipt = ffi.mint(fedId, quoteId).toDomain()
        refreshAfterCall()
        receipt
    }

    /** Poll a deposit quote until `PAID` and immediately mint the resulting eCash note. */
    suspend fun mintAndWait(
        quoteId: String,
        federationId: String? = null,
        pollInterval: Duration = 5.seconds,
        timeout: Duration = 30.minutes,
    ): MintReceipt = mapFfiErrors {
        val fedId = resolveFederationId(federationId)
        val receipt = ffi.mintWait(
            fedId,
            quoteId,
            pollInterval.inWholeMilliseconds.coerceAtLeast(100L).toULong(),
            timeout.inWholeMilliseconds.coerceAtLeast(1_000L).toULong(),
        ).toDomain()
        refreshAfterCall()
        receipt
    }

    /**
     * Stream live L1 deposit confirmation progress as a cold Kotlin [Flow].
     *
     * When [autoMint] is `true` (default), automatically claims the eCash note as soon as the
     * quote reaches [MintQuoteState.PAID] and emits [MintProgress.Minted].
     */
    fun watchMintQuote(
        quoteId: String,
        federationId: String? = null,
        pollInterval: Duration = 5.seconds,
        autoMint: Boolean = true,
    ): Flow<MintProgress> = flow {
        val fedId = resolveFederationId(federationId)
        while (currentCoroutineContext().isActive) {
            val quote = pollMintQuote(quoteId, fedId)
            when (quote.state) {
                MintQuoteState.UNPAID -> {
                    emit(MintProgress.WaitingForPayment(quote))
                }
                MintQuoteState.SEEN_MEMPOOL -> {
                    if (quote.confirmations > 0) {
                        emit(
                            MintProgress.Confirming(
                                confirmations = quote.confirmations,
                                requiredConfirmations = quote.requiredConfirmations,
                                quote = quote,
                            ),
                        )
                    } else {
                        emit(MintProgress.SeenInMempool(quote))
                    }
                }
                MintQuoteState.PAID -> {
                    emit(MintProgress.Paid(quote))
                    if (autoMint) {
                        emit(MintProgress.Minting(quote))
                        val receipt = mint(quoteId, fedId)
                        emit(MintProgress.Minted(receipt))
                    }
                    return@flow
                }
                MintQuoteState.ISSUED -> {
                    emit(MintProgress.AlreadyIssued(quote))
                    return@flow
                }
                MintQuoteState.EXPIRED -> {
                    emit(MintProgress.Expired(quote))
                    return@flow
                }
                MintQuoteState.DOUBLE_SPEND_DETECTED -> {
                    emit(MintProgress.DoubleSpendDetected(quote))
                    return@flow
                }
            }
            delay(pollInterval)
        }
    }

    // -----------------------------------------------------------------------
    // Send & Receive (`scashA...` Bearer Notes + P2PK)
    // -----------------------------------------------------------------------

    /**
     * Send an exact [amount] as a portable `scashA...` bearer note (generates a Winterfell FRI STARK
     * `/v1/swap` proof off-thread and persists a write-ahead recovery record before broadcast).
     */
    suspend fun send(
        amount: Grains,
        memo: String = "",
        federationId: String? = null,
    ): SendReceipt = mapFfiErrors {
        val fedId = resolveFederationId(federationId)
        val res = ffi.send(fedId, amount.toULong(), memo).toDomain()
        refreshAfterCall()
        res
    }

    /**
     * Send an exact [amount] locked to a recipient's 83-byte SQIsign public key (166 hex chars).
     * If [locktimeOffsetSecs] is provided (`> 0`), the sender can reclaim via [refundHtlc] after
     * `attestedEpochTimestamp + locktimeOffsetSecs`.
     */
    suspend fun sendP2pk(
        amount: Grains,
        receiverPubkeyHex: String,
        locktimeOffsetSecs: Long? = null,
        memo: String = "",
        federationId: String? = null,
    ): SendReceipt = mapFfiErrors {
        requireNonNegativeLocktimeOffset(locktimeOffsetSecs)
        val fedId = resolveFederationId(federationId)
        val res = ffi.sendP2pk(
            fedId,
            amount.toULong(),
            receiverPubkeyHex.trim(),
            locktimeOffsetSecs?.toULong(),
            memo,
        ).toDomain()
        refreshAfterCall()
        res
    }

    /**
     * Send an exact [amount] locked to [receiverPubkeyHex] with its note secret derived via
     * SIP-0002 §3.7 `scruple-ecash-context-v1` from `(contextHashHex, noteIndex = 0, saltHex)`.
     */
    suspend fun sendP2pkWithContext(
        amount: Grains,
        receiverPubkeyHex: String,
        contextHashHex: String,
        saltHex: String,
        locktimeOffsetSecs: Long? = null,
        memo: String = "",
        federationId: String? = null,
    ): SendReceipt = mapFfiErrors {
        requireNonNegativeLocktimeOffset(locktimeOffsetSecs)
        val fedId = resolveFederationId(federationId)
        val res = ffi.sendP2pkWithContext(
            fedId,
            amount.toULong(),
            receiverPubkeyHex.trim(),
            locktimeOffsetSecs?.toULong(),
            memo,
            contextHashHex.trim(),
            saltHex.trim(),
        ).toDomain()
        refreshAfterCall()
        res
    }

    /** Resume an interrupted write-ahead send by its `requestId`. */
    suspend fun resumePendingSend(requestId: String): SendReceipt = mapFfiErrors {
        val res = ffi.resumePendingSend(requestId).toDomain()
        refreshAfterCall()
        res
    }

    /**
     * Receive an incoming `scashA...` bearer (or P2PK) token with **mandatory swap-on-receipt**.
     * Automatically joins and cryptographically verifies the federation if not yet joined, then
     * swaps into a fresh seed-derived note with an encrypted recovery hint.
     */
    suspend fun receive(token: String): ReceiveReceipt = mapFfiErrors {
        val res = ffi.receive(token.trim()).toDomain()
        refreshAfterCall()
        res
    }

    // -----------------------------------------------------------------------
    // SIP-0002 §3.6 Prepared Receive Secrets (Seedless Bearer Receive)
    // -----------------------------------------------------------------------

    /**
     * Prepare a bounded, refillable pool (`1..=32`) of one-way receive secrets for the active tree
     * of [federationId] so a locked [ScruplePreparedReceiver] can receive plain bearer `scashA...`
     * tokens without unlocking the wallet seed.
     *
     * Repeated calls reuse existing unused reservations rather than blindly bumping HD counters.
     */
    suspend fun prepareReceiveSecrets(
        targetCount: Int = 8,
        federationId: String? = null,
    ): PreparedReceiveBundle = mapFfiErrors {
        val max = ScruplePreparedReceiver.MAX_SECRETS
        if (targetCount < 1 || targetCount > max) {
            throw ScrupleError.InvalidArgument("targetCount must be in 1..$max, got $targetCount")
        }
        val fedId = resolveFederationId(federationId)
        val bundle = ffi.prepareReceiveSecrets(fedId, targetCount.toUInt()).toDomain()
        refreshAfterCall()
        bundle
    }

    /**
     * Cryptographically verify and import a single [PreparedReceiveReceipt] produced while locked.
     *
     * Re-verifies deterministic secret derivation, ML-DSA-65 attestations, and Merkle inclusion,
     * advances counters monotonically, retires the reservation, and reconciles outbox records.
     */
    suspend fun importPreparedReceive(receipt: PreparedReceiveReceipt): ImportedPreparedNote =
        importPreparedReceiveJson(receipt.receiptJson)

    /** Same as [importPreparedReceive], accepting a serialized [PreparedReceiveReceipt.receiptJson]. */
    suspend fun importPreparedReceiveJson(receiptJson: String): ImportedPreparedNote = mapFfiErrors {
        val imported = ffi.importPreparedReceive(receiptJson).toDomain()
        refreshAfterCall()
        imported
    }

    /** Cryptographically verify and import a batch of [PreparedReceiveReceipt]s in order. */
    suspend fun importPreparedReceives(
        receipts: List<PreparedReceiveReceipt>,
    ): List<ImportedPreparedNote> = mapFfiErrors {
        val imported = ffi.importPreparedReceives(receipts.map { it.receiptJson }).map { it.toDomain() }
        refreshAfterCall()
        imported
    }

    /**
     * Convenience helper on unlock: verify & import all pending receipts from [receiver],
     * acknowledge imported receipt IDs on [receiver], and refresh [state].
     */
    suspend fun importFromPreparedReceiver(
        receiver: ScruplePreparedReceiver,
    ): List<ImportedPreparedNote> {
        val pending = receiver.pendingReceipts()
        if (pending.isEmpty()) return emptyList()
        val imported = importPreparedReceives(pending)
        receiver.acknowledgeImported(imported.map { it.receiptId })
        return imported
    }

    // -----------------------------------------------------------------------
    // Withdraw / Melt (eCash -> Scruple L1 Address)
    // -----------------------------------------------------------------------

    /**
     * Withdraw eCash to a Scruple L1 Bech32m address (`xsl1...` / `txsl1...` / `dxsl1...`).
     *
     * Uses confirmation-atomic melting: nullifiers stay `PENDING` until L1 confirmation, and
     * timed-out melts safely refund via Path A clean un-spend (`useRefundNote = false`, default)
     * or Path B refund-note mint (`useRefundNote = true`).
     */
    suspend fun melt(
        address: String,
        amount: Grains,
        speed: MeltSpeed = MeltSpeed.BATCHED,
        useRefundNote: Boolean = false,
        federationId: String? = null,
    ): MeltSubmission = mapFfiErrors {
        val fedId = resolveFederationId(federationId)
        val sub = ffi.melt(
            fedId,
            address.trim(),
            amount.toULong(),
            speed.toFfi(),
            useRefundNote,
        ).toDomain()
        refreshAfterCall()
        sub
    }

    /** Poll an active melt quote; automatically reconciles local notes on `CONFIRMED` or `REFUNDED`. */
    suspend fun pollMelt(
        quoteId: String,
        federationId: String? = null,
    ): MeltQuote = mapFfiErrors {
        val fedId = resolveFederationId(federationId)
        val quote = ffi.pollMelt(fedId, quoteId).toDomain()
        refreshAfterCall()
        quote
    }

    /** Execute/retry an unsubmitted write-ahead pending melt by its `quoteId`. */
    suspend fun executePendingMelt(quoteId: String): MeltSubmission = mapFfiErrors {
        val sub = ffi.executePendingMelt(quoteId).toDomain()
        refreshAfterCall()
        sub
    }

    /** Stream confirmation-atomic L1 withdrawal progress as a cold Kotlin [Flow]. */
    fun watchMelt(
        quoteId: String,
        federationId: String? = null,
        pollInterval: Duration = 5.seconds,
    ): Flow<MeltProgress> = flow {
        val fedId = resolveFederationId(federationId)
        while (currentCoroutineContext().isActive) {
            val quote = pollMelt(quoteId, fedId)
            when (quote.state) {
                MeltState.UNPAID, MeltState.PENDING -> emit(MeltProgress.Pending(quote))
                MeltState.AWAITING_REFILL -> emit(MeltProgress.AwaitingRefill(quote))
                MeltState.BROADCAST -> emit(
                    MeltProgress.Broadcast(
                        l1Txid = quote.l1Txid,
                        confirmations = quote.confirmations,
                        requiredConfirmations = quote.requiredConfirmations,
                        quote = quote,
                    ),
                )
                MeltState.CONFIRMED -> {
                    emit(MeltProgress.Confirmed(quote.l1Txid, quote))
                    return@flow
                }
                MeltState.REFUNDED -> {
                    emit(MeltProgress.Refunded(quote.refundLeafIndex, quote))
                    return@flow
                }
                MeltState.EXPIRED -> {
                    emit(MeltProgress.Expired(quote))
                    return@flow
                }
            }
            delay(pollInterval)
        }
    }

    // -----------------------------------------------------------------------
    // Crash Recovery & Seed Restore
    // -----------------------------------------------------------------------

    /** Resume all interrupted sends, receives, mints, and melts persisted on disk. */
    suspend fun recoverPending(): RecoverySummary = mapFfiErrors {
        val summary = ffi.recoverPending().toDomain()
        refreshAfterCall()
        summary
    }

    /** Scan a joined federation using privacy-padded `/v1/restore` + `/v1/checkstate`. */
    suspend fun restoreFederation(
        federationId: String? = null,
        gapLimit: Int? = null,
    ): RestoreSummary = mapFfiErrors {
        val fedId = resolveFederationId(federationId)
        val summary = ffi.restoreFederation(fedId, gapLimit?.toUInt()).toDomain()
        refreshAfterCall()
        summary
    }

    // -----------------------------------------------------------------------
    // Post-Quantum Cross-Federation HTLC Swaps (BLAKE3 + SQIsign)
    // -----------------------------------------------------------------------

    /** Generate a post-quantum HTLC invoice and persist its 32-byte preimage locally. */
    suspend fun createHtlcInvoice(
        amount: Grains,
        federationId: String? = null,
    ): HtlcInvoice = mapFfiErrors {
        val invoice = ffi.htlcCreateInvoice(amount.toULong(), federationId).toDomain()
        refreshAfterCall()
        invoice
    }

    /** Lock an HTLC `scashA...` note evaluated strictly against BFT consensus `epoch_timestamp`. */
    suspend fun createHtlcNote(
        amount: Grains,
        htlcDigestHex: String,
        receiverPubkeyHex: String,
        locktimeOffsetSecs: Long,
        memo: String = "",
        federationId: String? = null,
    ): HtlcNoteReceipt = mapFfiErrors {
        requirePositiveLocktimeOffset(locktimeOffsetSecs)
        val fedId = resolveFederationId(federationId)
        val receipt = ffi.htlcCreateNote(
            fedId,
            amount.toULong(),
            htlcDigestHex.trim(),
            receiverPubkeyHex.trim(),
            locktimeOffsetSecs.toULong(),
            memo,
        ).toDomain()
        refreshAfterCall()
        receipt
    }

    /**
     * Lock an HTLC `scashA...` note to a Lightning payment hash (`SHA256(preimage)`), so paying the
     * invoice reveals the preimage that claims it. Fails if the federation doesn't support lock tag `0x03`.
     *
     * If you need [checkHtlcPreimage] to give you the preimage afterwards, as the seller behind a hold
     * invoice does, call [syncFederation] first and don't lock unless [FederationInfo.htlcPreimageDisclosure]
     * is true. This method doesn't check that for you.
     */
    suspend fun createHtlcSha256Note(
        amount: Grains,
        paymentHashHex: String,
        receiverPubkeyHex: String,
        locktimeOffsetSecs: Long,
        memo: String = "",
        federationId: String? = null,
    ): HtlcNoteReceipt = mapFfiErrors {
        requirePositiveLocktimeOffset(locktimeOffsetSecs)
        val fedId = resolveFederationId(federationId)
        val receipt = ffi.htlcCreateSha256Note(
            fedId,
            amount.toULong(),
            paymentHashHex.trim(),
            receiverPubkeyHex.trim(),
            locktimeOffsetSecs.toULong(),
            memo,
        ).toDomain()
        refreshAfterCall()
        receipt
    }

    /** Claim an incoming HTLC `scashA...` note by supplying its 32-byte preimage hex. */
    suspend fun claimHtlc(token: String, preimageHex: String): ReceiveReceipt = mapFfiErrors {
        val res = ffi.htlcClaim(token.trim(), preimageHex.trim()).toDomain()
        refreshAfterCall()
        res
    }

    /** Reclaim an expired HTLC or P2PK `scashA...` note after consensus `epoch_timestamp >= locktime`. */
    suspend fun refundHtlc(token: String): ReceiveReceipt = mapFfiErrors {
        val res = ffi.htlcRefund(token.trim()).toDomain()
        refreshAfterCall()
        res
    }

    /**
     * Ask the federation whether the HTLC note in [token] has been claimed, and get its preimage if so.
     * It works for any HTLC note on a federation this wallet has joined, and changes nothing.
     */
    suspend fun checkHtlcPreimage(token: String): HtlcPreimageStatus = mapFfiErrors {
        ffi.htlcCheckPreimage(token.trim()).toDomain()
    }

    /**
     * Close this wallet so it can be opened again.
     *
     * Calls already running still finish and return their results, such as a send's token, but
     * [state] stops updating, and calls made after closing throw. The wallet stays locked until the
     * last running call has finished, so opening it again waits for that. Close the wallet before
     * deleting, moving or replacing its folder.
     */
    override fun close() {
        closed.set(true)
        ffi.close()
    }

    private fun resolveFederationId(explicit: String?): String {
        if (!explicit.isNullOrBlank()) return explicit.trim()
        val feds = _state.value.federations
        return when (feds.size) {
            0 -> throw ScrupleError.NoFederationJoined()
            1 -> feds[0].federationId
            else -> throw ScrupleError.AmbiguousFederation(feds.map { it.federationId })
        }
    }

    companion object {
        /** Return `true` if a persisted wallet already exists in [walletDir]. */
        fun exists(walletDir: File): Boolean = walletExists(walletDir.absolutePath)

        /** Return `true` if a persisted wallet already exists at [walletDirPath]. */
        fun exists(walletDirPath: String): Boolean = walletExists(walletDirPath)

        /**
         * Create a brand-new 24-word BIP-39 wallet on disk.
         * Optionally encrypts `wallet.json` with Argon2id + ChaCha20-Poly1305 when [passphrase] is non-null.
         */
        suspend fun create(
            walletDir: File,
            network: ScrupleNetwork,
            passphrase: String? = null,
            defaultSoftCap: Grains? = null,
        ): CreatedWallet = mapFfiErrors {
            val created = createWallet(
                walletDir.absolutePath,
                network.toFfi(),
                passphrase,
                defaultSoftCap?.toULong(),
            )
            CreatedWallet(
                wallet = wrap(created.wallet),
                mnemonic = created.mnemonic,
            )
        }

        /**
         * Initialize a new wallet from an existing 24-word BIP-39 mnemonic without scanning federations yet.
         *
         * Fails if [walletDir] already has a wallet, even one with the same words, because replacing it
         * would lose its pending operations. Delete the old wallet first to replace it on purpose.
         */
        suspend fun fromMnemonic(
            walletDir: File,
            network: ScrupleNetwork,
            mnemonic: String,
            passphrase: String? = null,
            defaultSoftCap: Grains? = null,
        ): ScrupleWallet = mapFfiErrors {
            val ffi = walletFromMnemonic(
                walletDir.absolutePath,
                network.toFfi(),
                mnemonic.trim(),
                passphrase,
                defaultSoftCap?.toULong(),
            )
            wrap(ffi)
        }

        /**
         * Initialize a new isolated SIP-0003 sub-seed wallet from an `xslsubA...` envelope without
         * scanning federations yet.
         *
         * Strictly validates [subSeedToken] per SIP-0003 §3.4 (whitespace is rejected; trim pasted
         * UI text explicitly first). Fails if [walletDir] already has a wallet. Never persists a
         * master 24-word mnemonic.
         */
        suspend fun fromSubSeed(
            walletDir: File,
            network: ScrupleNetwork,
            subSeedToken: String,
            passphrase: String? = null,
            defaultSoftCap: Grains? = null,
        ): ScrupleWallet = mapFfiErrors {
            val ffi = walletFromSubSeed(
                walletDir.absolutePath,
                network.toFfi(),
                subSeedToken,
                passphrase,
                defaultSoftCap?.toULong(),
            )
            wrap(ffi)
        }

        /**
         * Open an existing persisted wallet and enforce [network] match.
         * Set [autoRecover] to `true` to automatically resume any interrupted sends/receives/melts on startup.
         */
        suspend fun open(
            walletDir: File,
            network: ScrupleNetwork,
            passphrase: String? = null,
            autoRecover: Boolean = false,
        ): ScrupleWallet = mapFfiErrors {
            val ffi = openWallet(walletDir.absolutePath, network.toFfi(), passphrase)
            val wallet = wrap(ffi)
            closeOnFailure(wallet) {
                if (autoRecover && wallet.state.value.hasPendingOperations) {
                    wallet.recoverPending()
                }
            }
            wallet
        }

        /**
         * One-liner app startup helper: opens an existing wallet in [walletDir] if present,
         * or creates a new 24-word wallet if not.
         */
        suspend fun openOrCreate(
            walletDir: File,
            network: ScrupleNetwork,
            passphrase: String? = null,
            defaultSoftCap: Grains? = null,
            autoRecover: Boolean = false,
        ): OpenOrCreateResult {
            return if (exists(walletDir)) {
                OpenOrCreateResult.Opened(
                    open(walletDir, network, passphrase, autoRecover = autoRecover),
                )
            } else {
                val created = create(walletDir, network, passphrase, defaultSoftCap)
                OpenOrCreateResult.Created(created.wallet, created.mnemonic)
            }
        }

        /**
         * Restore a wallet from a 24-word BIP-39 mnemonic across one or more federation URLs
         * using privacy-padded `/v1/restore` + `/v1/checkstate` while preserving monotonic HD counters.
         */
        suspend fun restore(
            walletDir: File,
            network: ScrupleNetwork,
            mnemonic: String,
            federationUrls: List<String>,
            passphrase: String? = null,
            gapLimit: Int? = null,
        ): RestoredWallet = mapFfiErrors {
            val restored = restoreWallet(
                walletDir.absolutePath,
                network.toFfi(),
                mnemonic.trim(),
                passphrase,
                federationUrls,
                gapLimit?.toUInt(),
            )
            RestoredWallet(
                wallet = wrap(restored.wallet),
                summaries = restored.summaries.map { it.toDomain() },
            )
        }

        /**
         * Restore an isolated SIP-0003 sub-seed wallet from an `xslsubA...` envelope across one or
         * more federation URLs using privacy-padded `/v1/restore` + `/v1/checkstate`.
         */
        suspend fun restoreFromSubSeed(
            walletDir: File,
            network: ScrupleNetwork,
            subSeedToken: String,
            federationUrls: List<String>,
            passphrase: String? = null,
            gapLimit: Int? = null,
        ): RestoredWallet = mapFfiErrors {
            val restored = restoreWalletFromSubSeed(
                walletDir.absolutePath,
                network.toFfi(),
                subSeedToken,
                passphrase,
                federationUrls,
                gapLimit?.toUInt(),
            )
            RestoredWallet(
                wallet = wrap(restored.wallet),
                summaries = restored.summaries.map { it.toDomain() },
            )
        }

        /**
         * Targeted SIP-0003 §3.5 recovery of child slot [subseedIndex] (`1..=4294967295`) directly
         * from a master 24-word BIP-39 [mnemonic]. Persists ONLY the isolated sub-seed on disk —
         * never stores the master mnemonic.
         */
        suspend fun restoreSubSeedFromMnemonic(
            walletDir: File,
            network: ScrupleNetwork,
            mnemonic: String,
            subseedIndex: Long,
            federationUrls: List<String>,
            passphrase: String? = null,
            gapLimit: Int? = null,
        ): RestoredWallet = mapFfiErrors {
            val index = requireValidSubSeedIndex(subseedIndex)
            val restored = restoreSubSeedWalletFromMnemonic(
                walletDir.absolutePath,
                network.toFfi(),
                mnemonic.trim(),
                index,
                passphrase,
                federationUrls,
                gapLimit?.toUInt(),
            )
            RestoredWallet(
                wallet = wrap(restored.wallet),
                summaries = restored.summaries.map { it.toDomain() },
            )
        }

        private suspend fun wrap(ffi: FfiWallet): ScrupleWallet =
            closeOnFailure(ffi) { ScrupleWallet(ffi, ffi.snapshot().toDomain()) }

        /** The caller never gets a wallet that failed to open, so nothing else could close it. */
        private inline fun <T> closeOnFailure(wallet: AutoCloseable, block: () -> T): T = try {
            block()
        } catch (e: Throwable) {
            // A failure to close must not hide why opening failed.
            runCatching { wallet.close() }.onFailure { e.addSuppressed(it) }
            throw e
        }
    }
}
