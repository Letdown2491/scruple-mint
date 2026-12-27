package money.scruple.ecash

import money.scruple.ecash.ffi.*

enum class ScrupleNetwork {
    MAINNET,
    TESTNET,
    DEVNET;

    internal fun toFfi(): FfiNetwork = when (this) {
        MAINNET -> FfiNetwork.MAINNET
        TESTNET -> FfiNetwork.TESTNET
        DEVNET -> FfiNetwork.DEVNET
    }

    companion object {
        internal fun fromFfi(value: FfiNetwork): ScrupleNetwork = when (value) {
            FfiNetwork.MAINNET -> MAINNET
            FfiNetwork.TESTNET -> TESTNET
            FfiNetwork.DEVNET -> DEVNET
        }
    }
}

enum class CustodyMode {
    FEDERATED_XSL2_TIERED,
    SINGLE_NODE_DEV;

    companion object {
        internal fun fromFfi(value: FfiCustodyMode): CustodyMode = when (value) {
            FfiCustodyMode.FEDERATED_XSL2_TIERED -> FEDERATED_XSL2_TIERED
            FfiCustodyMode.SINGLE_NODE_DEV -> SINGLE_NODE_DEV
        }
    }
}

enum class FederationStatus {
    ACTIVE,
    MIGRATING;

    companion object {
        internal fun fromFfi(value: FfiFederationStatus): FederationStatus = when (value) {
            FfiFederationStatus.ACTIVE -> ACTIVE
            FfiFederationStatus.MIGRATING -> MIGRATING
        }
    }
}

enum class MintQuoteState {
    UNPAID,
    SEEN_MEMPOOL,
    PAID,
    ISSUED,
    EXPIRED,
    DOUBLE_SPEND_DETECTED;

    val isTerminal: Boolean
        get() = this == ISSUED || this == EXPIRED || this == DOUBLE_SPEND_DETECTED

    companion object {
        internal fun fromFfi(value: FfiMintQuoteState): MintQuoteState = when (value) {
            FfiMintQuoteState.UNPAID -> UNPAID
            FfiMintQuoteState.SEEN_MEMPOOL -> SEEN_MEMPOOL
            FfiMintQuoteState.PAID -> PAID
            FfiMintQuoteState.ISSUED -> ISSUED
            FfiMintQuoteState.EXPIRED -> EXPIRED
            FfiMintQuoteState.DOUBLE_SPEND_DETECTED -> DOUBLE_SPEND_DETECTED
        }
    }
}

enum class MeltSpeed {
    BATCHED,
    IMMEDIATE;

    internal fun toFfi(): FfiMeltSpeed = when (this) {
        BATCHED -> FfiMeltSpeed.BATCHED
        IMMEDIATE -> FfiMeltSpeed.IMMEDIATE
    }

    companion object {
        internal fun fromFfi(value: FfiMeltSpeed): MeltSpeed = when (value) {
            FfiMeltSpeed.BATCHED -> BATCHED
            FfiMeltSpeed.IMMEDIATE -> IMMEDIATE
        }
    }
}

enum class MeltState {
    UNPAID,
    PENDING,
    AWAITING_REFILL,
    BROADCAST,
    CONFIRMED,
    REFUNDED,
    EXPIRED;

    val isTerminal: Boolean
        get() = this == CONFIRMED || this == REFUNDED || this == EXPIRED

    companion object {
        internal fun fromFfi(value: FfiMeltState): MeltState = when (value) {
            FfiMeltState.UNPAID -> UNPAID
            FfiMeltState.PENDING -> PENDING
            FfiMeltState.AWAITING_REFILL -> AWAITING_REFILL
            FfiMeltState.BROADCAST -> BROADCAST
            FfiMeltState.CONFIRMED -> CONFIRMED
            FfiMeltState.REFUNDED -> REFUNDED
            FfiMeltState.EXPIRED -> EXPIRED
        }
    }
}

sealed class NoteState {
    data object Unspent : NoteState()
    data class PendingSend(val requestId: String) : NoteState()
    data class PendingMelt(val quoteId: String) : NoteState()
    data object Spent : NoteState()

    companion object {
        internal fun fromFfi(value: FfiNoteState): NoteState = when (value) {
            is FfiNoteState.Unspent -> Unspent
            is FfiNoteState.PendingSend -> PendingSend(value.requestId)
            is FfiNoteState.PendingMelt -> PendingMelt(value.quoteId)
            is FfiNoteState.Spent -> Spent
        }
    }
}

data class GuardianInfo(
    val guardianId: Int,
    val name: String,
    val url: String,
)

data class RetiredTreeInfo(
    val treeId: Int,
    val leafCount: Long,
    val retiredAtEpoch: Long,
    val sunsetUnix: Long,
)

data class FederationInfo(
    val federationId: String,
    val network: ScrupleNetwork,
    val suiteId: Int,
    val status: FederationStatus,
    val migrationTargetFedId: String?,
    val migrationDeadlineUnix: Long?,
    val custodyMode: CustodyMode,
    val threshold: Int,
    val guardiansTotal: Int,
    val guardians: List<GuardianInfo>,
    val activeTreeId: Int,
    val retiredTrees: List<RetiredTreeInfo>,
    val swapFee: Grains,
    val minMeltFeeReserve: Grains,
    val minMint: Grains,
    val maxMint: Grains,
    val minMelt: Grains,
    val maxMelt: Grains,
    val standardConfirmations: Long,
    val meltBatchIntervalSecs: Long,
    val meltTimeoutSecs: Long,
    val epochId: Long,
    val epochTimestamp: Long,
    /** Lock tags the federation accepts: `0x01` P2PK, `0x02` BLAKE3 HTLC, `0x03` SHA-256 HTLC. */
    val supportedLockTags: List<Int> = listOf(1, 2),
    /**
     * Whether the federation reveals an HTLC's preimage once it's claimed, so [ScrupleWallet.checkHtlcPreimage]
     * can return it. This is what it said when last synced, so call [ScrupleWallet.syncFederation] before relying on it.
     */
    val htlcPreimageDisclosure: Boolean = false,
) {
    val quorumLabel: String get() = "$threshold-of-$guardiansTotal"

    /** Whether notes can be locked to a Lightning payment hash with [ScrupleWallet.createHtlcSha256Note]. */
    val supportsSha256Htlc: Boolean get() = 3 in supportedLockTags
}

data class FederationSummary(
    val info: FederationInfo,
    val guardianUrls: List<String>,
    val softBalanceCap: Grains,
    val lastAttestedEpochId: Long,
    val lastAttestedEpochTimestamp: Long,
) {
    val federationId: String get() = info.federationId
}

data class FederationBalance(
    val federationId: String,
    val network: ScrupleNetwork,
    val unspent: Grains,
    val pendingSend: Grains,
    val pendingMelt: Grains,
    val softBalanceCap: Grains,
    val unspentNoteCount: Long,
    val retiredTreeNoteCount: Long,
    val retiredTreeBalance: Grains,
    val guardianUrls: List<String>,
)

data class WalletNote(
    val id: String,
    val federationId: String,
    val treeId: Int,
    val leafIndex: Long,
    val amount: Grains,
    val isHdDerived: Boolean,
    val state: NoteState,
)

data class MintQuote(
    val quoteId: String,
    val federationId: String?,
    val address: String,
    val amount: Grains,
    val credited: Grains,
    val confirmations: Long,
    val requiredConfirmations: Long,
    val state: MintQuoteState,
    val expiryUnix: Long,
    val monitorUntilUnix: Long,
    val l1Txid: String?,
    val additionalQuoteIds: List<String>,
)

data class MintReceipt(
    val note: WalletNote,
    val quoteId: String,
    val treeId: Int,
    val leafIndices: List<Long>,
    val newRootHex: String,
    val epochId: Long,
    val epochTimestamp: Long,
)

data class SwapReceipt(
    val requestId: String,
    val outTreeId: Int,
    val leafIndices: List<Long>,
    val newRootHex: String,
    val epochId: Long,
    val epochTimestamp: Long,
)

data class SendReceipt(
    val token: String,
    val amount: Grains,
    val fee: Grains,
    val change: Grains,
    val swap: SwapReceipt,
)

data class ReceiveReceipt(
    val note: WalletNote,
    val swap: SwapReceipt,
)

data class MeltQuote(
    val quoteId: String,
    val address: String,
    val amount: Grains,
    val feeReserve: Grains,
    val speed: MeltSpeed,
    val state: MeltState,
    val expiryUnix: Long,
    val l1Txid: String?,
    val confirmations: Long,
    val requiredConfirmations: Long,
    val changeLeafIndices: List<Long>,
    val refundLeafIndex: Long?,
)

data class MeltReceipt(
    val requestId: String,
    val quoteId: String,
    val state: MeltState,
    val l1Txid: String?,
    val confirmations: Long,
    val requiredConfirmations: Long,
    val changeLeafIndices: List<Long>,
    val refundLeafIndex: Long?,
    val epochId: Long,
    val epochTimestamp: Long,
)

data class MeltSubmission(
    val quote: MeltQuote,
    val response: MeltReceipt,
    val meltAmount: Grains,
    val feeReserve: Grains,
    val change: Grains,
)

data class PendingSend(
    val requestId: String,
    val federationId: String,
    val recipientAmount: Grains,
    val changeAmount: Grains,
    val fee: Grains,
    val memo: String,
)

data class PendingReceive(
    val requestId: String,
    val token: String,
    val outAmount: Grains,
    val fee: Grains,
)

data class PendingMelt(
    val quoteId: String,
    val requestId: String,
    val federationId: String,
    val targetAddress: String,
    val amount: Grains,
    val feeReserve: Grains,
    val submitted: Boolean,
    val state: MeltState,
    val l1Txid: String?,
)

/**
 * Immutable reactive snapshot of the entire wallet state, exposed via [ScrupleWallet.state].
 * Ideal for driving Jetpack Compose UIs with `val state by wallet.state.collectAsState()`.
 */
data class WalletSnapshot(
    val network: ScrupleNetwork,
    val sqisignPubkeyHex: String,
    val totalUnspent: Grains,
    val totalPendingSend: Grains,
    val totalPendingMelt: Grains,
    val totalRetiredTree: Grains,
    val federations: List<FederationSummary>,
    val balances: List<FederationBalance>,
    val notes: List<WalletNote>,
    val pendingMints: List<MintQuote>,
    val pendingSends: List<PendingSend>,
    val pendingReceives: List<PendingReceive>,
    val pendingMelts: List<PendingMelt>,
    val isSubSeed: Boolean = false,
    val subseedIndex: Long? = null,
) {
    val hasJoinedFederations: Boolean get() = federations.isNotEmpty()
    val hasRetiredNotes: Boolean get() = totalRetiredTree.isPositive
    val hasPendingOperations: Boolean
        get() = pendingSends.isNotEmpty() ||
            pendingReceives.isNotEmpty() ||
            pendingMelts.any { !it.state.isTerminal }

    val primaryFederation: FederationSummary?
        get() = federations.singleOrNull() ?: federations.firstOrNull()

    fun balanceFor(federationId: String): FederationBalance? =
        balances.firstOrNull { it.federationId == federationId }

    fun federation(federationId: String): FederationSummary? =
        federations.firstOrNull { it.federationId == federationId }
}

data class RecoverySummary(
    val recoveredSends: List<SendReceipt>,
    val recoveredMints: List<String>,
    val recoveredReceives: List<String>,
    val recoveredMelts: List<String>,
    val errors: List<String>,
) {
    val totalRecoveredCount: Int
        get() = recoveredSends.size + recoveredMints.size + recoveredReceives.size + recoveredMelts.size
}

data class RestoreSummary(
    val federationId: String,
    val treesScanned: List<Int>,
    val totalHintsFound: Long,
    val unspentNotesRestored: Long,
    val restoredBalance: Grains,
    val nextCounters: Map<Int, Long>,
)

data class HtlcInvoice(
    val amount: Grains,
    val htlcDigestHex: String,
    val receiverPubkeyHex: String,
    val preimageHex: String,
)

data class HtlcNoteReceipt(
    val send: SendReceipt,
    val htlcDigestHex: String,
    val receiverPubkeyHex: String,
    val refundPubkeyHex: String,
    val locktime: Long,
)

/** What a federation says about an HTLC note. See [ScrupleWallet.checkHtlcPreimage]. */
sealed class HtlcPreimageStatus {
    /** Not claimed or refunded yet. */
    data object Unspent : HtlcPreimageStatus()

    /** Being spent, but not final yet. Check again later. */
    data object Pending : HtlcPreimageStatus()

    /** Claimed with [preimageHex], which has been checked against the note's hash lock. */
    data class Claimed(val preimageHex: String) : HtlcPreimageStatus()

    /** Spent, but no preimage was revealed: it was refunded, or claimed on a mint that doesn't reveal them. */
    data object SpentWithoutPreimage : HtlcPreimageStatus()

    /** The federation has deleted the note's tree, so it can't say any more. */
    data object Pruned : HtlcPreimageStatus()
}

sealed class TokenLockInfo {
    data object Bearer : TokenLockInfo()
    data class P2pk(
        val receiverPubkeyHex: String,
        val locktime: Long,
        val refundPubkeyHex: String,
    ) : TokenLockInfo()

    data class Htlc(
        val htlcDigestHex: String,
        val receiverPubkeyHex: String,
        val locktime: Long,
        val refundPubkeyHex: String,
    ) : TokenLockInfo()

    /** An HTLC locked to a Lightning payment hash, `SHA256(preimage)`. */
    data class HtlcSha256(
        val paymentHashHex: String,
        val receiverPubkeyHex: String,
        val locktime: Long,
        val refundPubkeyHex: String,
    ) : TokenLockInfo()
}

data class TokenNoteInfo(
    val treeId: Int,
    val leafIndex: Long,
    val amount: Grains,
    val lock: TokenLockInfo,
    val commitmentHex: String = "",
    val nullifierHex: String = "",
)

data class TokenInfo(
    val version: Int,
    val suiteId: Int,
    val federationId: String,
    val gatewayUrl: String,
    val memo: String,
    val totalAmount: Grains,
    val noteCount: Int,
    val notes: List<TokenNoteInfo>,
) {
    val isBearerOnly: Boolean get() = notes.all { it.lock is TokenLockInfo.Bearer }
    val hasHtlc: Boolean get() = notes.any { it.lock is TokenLockInfo.Htlc || it.lock is TokenLockInfo.HtlcSha256 }
    val hasP2pk: Boolean get() = notes.any { it.lock is TokenLockInfo.P2pk }
}

data class AddressInfo(
    val address: String,
    val network: ScrupleNetwork,
    val version: Int,
    val isMultisig: Boolean,
    val hashHex: String,
)

/** Non-secret metadata decoded from a SIP-0003 `xslsubA...` envelope (never exposes raw seed bytes). */
data class SubSeedInfo(
    val version: Int,
    val subseedIndex: Long,
)

/** Lifecycle status of a provisioned SIP-0003 child slot tracked by a primary wallet (§3.5). */
enum class SubSeedSlotStatus {
    ACTIVE,
    RETIRED,
    COMPROMISED;

    internal fun toFfi(): FfiSubSeedSlotStatus = when (this) {
        ACTIVE -> FfiSubSeedSlotStatus.ACTIVE
        RETIRED -> FfiSubSeedSlotStatus.RETIRED
        COMPROMISED -> FfiSubSeedSlotStatus.COMPROMISED
    }

    companion object {
        internal fun fromFfi(value: FfiSubSeedSlotStatus): SubSeedSlotStatus = when (value) {
            FfiSubSeedSlotStatus.ACTIVE -> ACTIVE
            FfiSubSeedSlotStatus.RETIRED -> RETIRED
            FfiSubSeedSlotStatus.COMPROMISED -> COMPROMISED
        }
    }
}

/** Non-secret slot metadata stored on a primary wallet for a provisioned SIP-0003 sub-wallet. */
data class ProvisionedSubSeedRecord(
    val subseedIndex: Long,
    val label: String,
    val createdUnix: Long,
    val status: SubSeedSlotStatus,
)

/**
 * Result of provisioning a new sequential SIP-0003 child slot from a primary wallet.
 * [token] carries full spending authority for [subseedIndex], so [toString] redacts it.
 */
class ProvisionedSubSeed(
    val subseedIndex: Long,
    val token: String,
    val label: String,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ProvisionedSubSeed) return false
        return subseedIndex == other.subseedIndex && token == other.token && label == other.label
    }

    override fun hashCode(): Int {
        var result = subseedIndex.hashCode()
        result = 31 * result + token.hashCode()
        result = 31 * result + label.hashCode()
        return result
    }

    override fun toString(): String =
        "ProvisionedSubSeed(subseedIndex=$subseedIndex, label=$label, token=<redacted>)"
}

/**
 * Transferable SIP-0002 §3.6 prepared-receive bundle exported by [ScrupleWallet.prepareReceiveSecrets]
 * for ingestion by [ScruplePreparedReceiver.storeBundle]. Redacts [bundleJson] in [toString].
 *
 * Security note: A prepared receive secret remains the bearer spend secret of the note received
 * into it even after verified import into [ScrupleWallet], until that note is spent or rotated.
 */
class PreparedReceiveBundle(
    val federationId: String,
    val treeId: Int,
    val secretCount: Int,
    val bundleJson: String,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PreparedReceiveBundle) return false
        return federationId == other.federationId &&
            treeId == other.treeId &&
            secretCount == other.secretCount &&
            bundleJson == other.bundleJson
    }

    override fun hashCode(): Int {
        var result = federationId.hashCode()
        result = 31 * result + treeId
        result = 31 * result + secretCount
        result = 31 * result + bundleJson.hashCode()
        return result
    }

    override fun toString(): String =
        "PreparedReceiveBundle(federationId=$federationId, treeId=$treeId, secretCount=$secretCount, bundleJson=<redacted>)"
}

/**
 * Receipt returned by [ScruplePreparedReceiver.receive] for verified import into [ScrupleWallet]
 * on unlock via [ScrupleWallet.importPreparedReceive]. Redacts [receiptJson] in [toString].
 */
class PreparedReceiveReceipt(
    val id: String,
    val note: WalletNote,
    val swap: SwapReceipt,
    val counter: Long,
    val inTreeId: Int,
    val receiptJson: String,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PreparedReceiveReceipt) return false
        return id == other.id &&
            note == other.note &&
            swap == other.swap &&
            counter == other.counter &&
            inTreeId == other.inTreeId &&
            receiptJson == other.receiptJson
    }

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + note.hashCode()
        result = 31 * result + swap.hashCode()
        result = 31 * result + counter.hashCode()
        result = 31 * result + inTreeId
        result = 31 * result + receiptJson.hashCode()
        return result
    }

    override fun toString(): String =
        "PreparedReceiveReceipt(id=$id, note=$note, counter=$counter, inTreeId=$inTreeId, receiptJson=<redacted>)"
}

data class PreparedRecoverySummary(
    val recoveredReceipts: List<PreparedReceiveReceipt>,
    val errors: List<String>,
    val abandonedKeys: List<String> = emptyList(),
)

data class ImportedPreparedNote(
    val receiptId: String,
    val note: WalletNote,
    val inserted: Boolean,
)

data class CreatedWallet(
    val wallet: ScrupleWallet,
    val mnemonic: String,
)

data class RestoredWallet(
    val wallet: ScrupleWallet,
    val summaries: List<RestoreSummary>,
)

sealed class OpenOrCreateResult {
    abstract val wallet: ScrupleWallet

    data class Opened(override val wallet: ScrupleWallet) : OpenOrCreateResult()
    data class Created(override val wallet: ScrupleWallet, val mnemonic: String) : OpenOrCreateResult()
}

/** Progress events emitted by [ScrupleWallet.watchMintQuote]. */
sealed class MintProgress {
    data class WaitingForPayment(val quote: MintQuote) : MintProgress()
    data class SeenInMempool(val quote: MintQuote) : MintProgress()
    data class Confirming(
        val confirmations: Long,
        val requiredConfirmations: Long,
        val quote: MintQuote,
    ) : MintProgress()
    data class Paid(val quote: MintQuote) : MintProgress()
    data class Minting(val quote: MintQuote) : MintProgress()
    data class Minted(val receipt: MintReceipt) : MintProgress()
    data class AlreadyIssued(val quote: MintQuote) : MintProgress()
    data class Expired(val quote: MintQuote) : MintProgress()
    data class DoubleSpendDetected(val quote: MintQuote) : MintProgress()
}

/** Progress events emitted by [ScrupleWallet.watchMelt]. */
sealed class MeltProgress {
    data class Pending(val quote: MeltQuote) : MeltProgress()
    data class AwaitingRefill(val quote: MeltQuote) : MeltProgress()
    data class Broadcast(
        val l1Txid: String?,
        val confirmations: Long,
        val requiredConfirmations: Long,
        val quote: MeltQuote,
    ) : MeltProgress()
    data class Confirmed(val l1Txid: String?, val quote: MeltQuote) : MeltProgress()
    data class Refunded(val refundLeafIndex: Long?, val quote: MeltQuote) : MeltProgress()
    data class Expired(val quote: MeltQuote) : MeltProgress()
}

// ---------------------------------------------------------------------------
// Internal FFI -> Kotlin Mappers
// ---------------------------------------------------------------------------

internal fun FfiGuardianInfo.toDomain() = GuardianInfo(
    guardianId = guardianId.toInt(),
    name = name,
    url = url,
)

internal fun FfiRetiredTreeInfo.toDomain() = RetiredTreeInfo(
    treeId = treeId.toInt(),
    leafCount = leafCount.toLong(),
    retiredAtEpoch = retiredAtEpoch.toLong(),
    sunsetUnix = sunsetUnix.toLong(),
)

internal fun FfiFederationInfo.toDomain() = FederationInfo(
    federationId = federationId,
    network = ScrupleNetwork.fromFfi(network),
    suiteId = suiteId.toInt(),
    status = FederationStatus.fromFfi(status),
    migrationTargetFedId = migrationTargetFedId,
    migrationDeadlineUnix = migrationDeadlineUnix?.toLong(),
    custodyMode = CustodyMode.fromFfi(custodyMode),
    threshold = threshold.toInt(),
    guardiansTotal = guardiansTotal.toInt(),
    guardians = guardians.map { it.toDomain() },
    activeTreeId = activeTreeId.toInt(),
    retiredTrees = retiredTrees.map { it.toDomain() },
    swapFee = Grains.of(swapFeeGrains),
    minMeltFeeReserve = Grains.of(minMeltFeeReserveGrains),
    minMint = Grains.of(minMintGrains),
    maxMint = Grains.of(maxMintGrains),
    minMelt = Grains.of(minMeltGrains),
    maxMelt = Grains.of(maxMeltGrains),
    standardConfirmations = standardConfirmations.toLong(),
    meltBatchIntervalSecs = meltBatchIntervalSecs.toLong(),
    meltTimeoutSecs = meltTimeoutSecs.toLong(),
    epochId = epochId.toLong(),
    epochTimestamp = epochTimestamp.toLong(),
    // Mints from before lock tag 0x03 send no list; they accept 0x01 and 0x02, as in Rust.
    supportedLockTags = supportedLockTags.map { it.toInt() and 0xFF }.ifEmpty { listOf(1, 2) },
    htlcPreimageDisclosure = htlcPreimageDisclosure,
)

internal fun FfiFederationSummary.toDomain() = FederationSummary(
    info = info.toDomain(),
    guardianUrls = guardianUrls,
    softBalanceCap = Grains.of(softBalanceCapGrains),
    lastAttestedEpochId = lastAttestedEpochId.toLong(),
    lastAttestedEpochTimestamp = lastAttestedEpochTimestamp.toLong(),
)

internal fun FfiFederationBalance.toDomain() = FederationBalance(
    federationId = federationId,
    network = ScrupleNetwork.fromFfi(network),
    unspent = Grains.of(unspentGrains),
    pendingSend = Grains.of(pendingSendGrains),
    pendingMelt = Grains.of(pendingMeltGrains),
    softBalanceCap = Grains.of(softBalanceCapGrains),
    unspentNoteCount = unspentNoteCount.toLong(),
    retiredTreeNoteCount = retiredTreeNoteCount.toLong(),
    retiredTreeBalance = Grains.of(retiredTreeGrains),
    guardianUrls = guardianUrls,
)

internal fun FfiWalletNote.toDomain() = WalletNote(
    id = id,
    federationId = federationId,
    treeId = treeId.toInt(),
    leafIndex = leafIndex.toLong(),
    amount = Grains.of(amountGrains),
    isHdDerived = isHdDerived,
    state = NoteState.fromFfi(state),
)

internal fun FfiMintQuote.toDomain() = MintQuote(
    quoteId = quoteId,
    federationId = federationId,
    address = address,
    amount = Grains.of(amountGrains),
    credited = Grains.of(creditedGrains),
    confirmations = confirmations.toLong(),
    requiredConfirmations = requiredConfirmations.toLong(),
    state = MintQuoteState.fromFfi(state),
    expiryUnix = expiryUnix.toLong(),
    monitorUntilUnix = monitorUntilUnix.toLong(),
    l1Txid = l1Txid,
    additionalQuoteIds = additionalQuoteIds,
)

internal fun FfiMintResult.toDomain() = MintReceipt(
    note = note.toDomain(),
    quoteId = quoteId,
    treeId = treeId.toInt(),
    leafIndices = leafIndices.map { it.toLong() },
    newRootHex = newRootHex,
    epochId = epochId.toLong(),
    epochTimestamp = epochTimestamp.toLong(),
)

internal fun FfiSwapReceipt.toDomain() = SwapReceipt(
    requestId = requestId,
    outTreeId = outTreeId.toInt(),
    leafIndices = leafIndices.map { it.toLong() },
    newRootHex = newRootHex,
    epochId = epochId.toLong(),
    epochTimestamp = epochTimestamp.toLong(),
)

internal fun FfiSendResult.toDomain() = SendReceipt(
    token = token,
    amount = Grains.of(amountGrains),
    fee = Grains.of(feeGrains),
    change = Grains.of(changeGrains),
    swap = swap.toDomain(),
)

internal fun FfiReceiveResult.toDomain() = ReceiveReceipt(
    note = note.toDomain(),
    swap = swap.toDomain(),
)

internal fun FfiMeltQuote.toDomain() = MeltQuote(
    quoteId = quoteId,
    address = address,
    amount = Grains.of(amountGrains),
    feeReserve = Grains.of(feeReserveGrains),
    speed = MeltSpeed.fromFfi(speed),
    state = MeltState.fromFfi(state),
    expiryUnix = expiryUnix.toLong(),
    l1Txid = l1Txid,
    confirmations = confirmations.toLong(),
    requiredConfirmations = requiredConfirmations.toLong(),
    changeLeafIndices = changeLeafIndices.map { it.toLong() },
    refundLeafIndex = refundLeafIndex?.toLong(),
)

internal fun FfiMeltResponse.toDomain() = MeltReceipt(
    requestId = requestId,
    quoteId = quoteId,
    state = MeltState.fromFfi(state),
    l1Txid = l1Txid,
    confirmations = confirmations.toLong(),
    requiredConfirmations = requiredConfirmations.toLong(),
    changeLeafIndices = changeLeafIndices.map { it.toLong() },
    refundLeafIndex = refundLeafIndex?.toLong(),
    epochId = epochId.toLong(),
    epochTimestamp = epochTimestamp.toLong(),
)

internal fun FfiMeltSubmission.toDomain() = MeltSubmission(
    quote = quote.toDomain(),
    response = response.toDomain(),
    meltAmount = Grains.of(meltAmountGrains),
    feeReserve = Grains.of(feeReserveGrains),
    change = Grains.of(changeGrains),
)

internal fun FfiPendingSend.toDomain() = PendingSend(
    requestId = requestId,
    federationId = federationId,
    recipientAmount = Grains.of(recipientAmountGrains),
    changeAmount = Grains.of(changeAmountGrains),
    fee = Grains.of(feeGrains),
    memo = memo,
)

internal fun FfiPendingReceive.toDomain() = PendingReceive(
    requestId = requestId,
    token = token,
    outAmount = Grains.of(outAmountGrains),
    fee = Grains.of(feeGrains),
)

internal fun FfiPendingMelt.toDomain() = PendingMelt(
    quoteId = quoteId,
    requestId = requestId,
    federationId = federationId,
    targetAddress = targetAddress,
    amount = Grains.of(amountGrains),
    feeReserve = Grains.of(feeReserveGrains),
    submitted = submitted,
    state = MeltState.fromFfi(state),
    l1Txid = l1Txid,
)

internal fun FfiWalletSnapshot.toDomain() = WalletSnapshot(
    network = ScrupleNetwork.fromFfi(network),
    sqisignPubkeyHex = sqisignPubkeyHex,
    totalUnspent = Grains.of(totalUnspentGrains),
    totalPendingSend = Grains.of(totalPendingSendGrains),
    totalPendingMelt = Grains.of(totalPendingMeltGrains),
    totalRetiredTree = Grains.of(totalRetiredTreeGrains),
    federations = federations.map { it.toDomain() },
    balances = balances.map { it.toDomain() },
    notes = notes.map { it.toDomain() },
    pendingMints = pendingMints.map { it.toDomain() },
    pendingSends = pendingSends.map { it.toDomain() },
    pendingReceives = pendingReceives.map { it.toDomain() },
    pendingMelts = pendingMelts.map { it.toDomain() },
    isSubSeed = isSubSeed,
    subseedIndex = subseedIndex?.toLong(),
)

internal fun FfiRecoverySummary.toDomain() = RecoverySummary(
    recoveredSends = recoveredSends.map { it.toDomain() },
    recoveredMints = recoveredMints,
    recoveredReceives = recoveredReceives,
    recoveredMelts = recoveredMelts,
    errors = errors,
)

internal fun FfiRestoreSummary.toDomain() = RestoreSummary(
    federationId = federationId,
    treesScanned = treesScanned.map { it.toInt() },
    totalHintsFound = totalHintsFound.toLong(),
    unspentNotesRestored = unspentNotesRestored.toLong(),
    restoredBalance = Grains.of(restoredBalanceGrains),
    nextCounters = nextCounters.entries.associate { (k, v) -> k.toInt() to v.toLong() },
)

internal fun FfiHtlcInvoice.toDomain() = HtlcInvoice(
    amount = Grains.of(amountGrains),
    htlcDigestHex = htlcDigestHex,
    receiverPubkeyHex = receiverPkHex,
    preimageHex = preimageHex,
)

internal fun FfiHtlcNoteResult.toDomain() = HtlcNoteReceipt(
    send = send.toDomain(),
    htlcDigestHex = htlcDigestHex,
    receiverPubkeyHex = receiverPkHex,
    refundPubkeyHex = refundPkHex,
    locktime = locktime.toLong(),
)

internal fun FfiHtlcPreimageStatus.toDomain(): HtlcPreimageStatus = when (this) {
    is FfiHtlcPreimageStatus.Unspent -> HtlcPreimageStatus.Unspent
    is FfiHtlcPreimageStatus.Pending -> HtlcPreimageStatus.Pending
    is FfiHtlcPreimageStatus.Claimed -> HtlcPreimageStatus.Claimed(preimageHex)
    is FfiHtlcPreimageStatus.SpentWithoutPreimage -> HtlcPreimageStatus.SpentWithoutPreimage
    is FfiHtlcPreimageStatus.Pruned -> HtlcPreimageStatus.Pruned
}

internal fun FfiTokenLockInfo.toDomain(): TokenLockInfo = when (this) {
    is FfiTokenLockInfo.Bearer -> TokenLockInfo.Bearer
    is FfiTokenLockInfo.P2pk -> TokenLockInfo.P2pk(
        receiverPubkeyHex = receiverPkHex,
        locktime = locktime.toLong(),
        refundPubkeyHex = refundPkHex,
    )
    is FfiTokenLockInfo.Htlc -> TokenLockInfo.Htlc(
        htlcDigestHex = htlcDigestHex,
        receiverPubkeyHex = receiverPkHex,
        locktime = locktime.toLong(),
        refundPubkeyHex = refundPkHex,
    )
    is FfiTokenLockInfo.HtlcSha256 -> TokenLockInfo.HtlcSha256(
        paymentHashHex = htlcDigestHex,
        receiverPubkeyHex = receiverPkHex,
        locktime = locktime.toLong(),
        refundPubkeyHex = refundPkHex,
    )
}

internal fun FfiTokenNoteInfo.toDomain() = TokenNoteInfo(
    treeId = treeId.toInt(),
    leafIndex = leafIndex.toLong(),
    amount = Grains.of(amountGrains),
    lock = lock.toDomain(),
    commitmentHex = commitmentHex,
    nullifierHex = nullifierHex,
)

internal fun FfiTokenInfo.toDomain() = TokenInfo(
    version = version.toInt(),
    suiteId = suiteId.toInt(),
    federationId = federationId,
    gatewayUrl = gatewayUrl,
    memo = memo,
    totalAmount = Grains.of(totalAmountGrains),
    noteCount = noteCount.toInt(),
    notes = notes.map { it.toDomain() },
)

internal fun FfiAddressInfo.toDomain() = AddressInfo(
    address = address,
    network = ScrupleNetwork.fromFfi(network),
    version = version.toInt(),
    isMultisig = isMultisig,
    hashHex = hashHex,
)

internal fun FfiSubSeedInfo.toDomain() = SubSeedInfo(
    version = version.toInt() and 0xFF,
    subseedIndex = subseedIndex.toLong(),
)

internal fun FfiProvisionedSubSeedRecord.toDomain() = ProvisionedSubSeedRecord(
    subseedIndex = subseedIndex.toLong(),
    label = label,
    createdUnix = createdUnix.toLong(),
    status = SubSeedSlotStatus.fromFfi(status),
)

internal fun FfiProvisionedSubSeed.toDomain() = ProvisionedSubSeed(
    subseedIndex = subseedIndex.toLong(),
    token = token,
    label = label,
)

internal fun FfiPreparedReceiveBundle.toDomain() = PreparedReceiveBundle(
    federationId = federationId,
    treeId = treeId.toInt(),
    secretCount = secretCount.toInt(),
    bundleJson = bundleJson,
)

internal fun FfiPreparedReceiveReceipt.toDomain() = PreparedReceiveReceipt(
    id = id,
    note = note.toDomain(),
    swap = swap.toDomain(),
    counter = counter.toLong(),
    inTreeId = inTreeId.toInt(),
    receiptJson = receiptJson,
)

internal fun FfiPreparedRecoverySummary.toDomain() = PreparedRecoverySummary(
    recoveredReceipts = recoveredReceipts.map { it.toDomain() },
    errors = errors,
    abandonedKeys = abandonedKeys,
)

internal fun FfiImportedPreparedNote.toDomain() = ImportedPreparedNote(
    receiptId = receiptId,
    note = note.toDomain(),
    inserted = inserted,
)
