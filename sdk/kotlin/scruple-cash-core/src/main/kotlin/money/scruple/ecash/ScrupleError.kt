package money.scruple.ecash

import money.scruple.ecash.ffi.FfiUnlockRequiredReason
import money.scruple.ecash.ffi.FfiWalletException

/** Why a seedless prepared-receive operation requires unlocking the full wallet. */
enum class UnlockRequiredReason {
    /** Incoming token carries a P2PK (`0x01`) or HTLC (`0x02`/`0x03`) lock requiring seed keys. */
    LOCKED_TOKEN,
    /** Federation rotated `active_tree_id` since secrets were prepared; unlock to prepare for the new tree. */
    TREE_ROTATED,
    /** No unused prepared receive secrets remain for `(federationId, activeTreeId)`. */
    POOL_EXHAUSTED;

    companion object {
        internal fun fromFfi(value: FfiUnlockRequiredReason): UnlockRequiredReason = when (value) {
            FfiUnlockRequiredReason.LOCKED_TOKEN -> LOCKED_TOKEN
            FfiUnlockRequiredReason.TREE_ROTATED -> TREE_ROTATED
            FfiUnlockRequiredReason.POOL_EXHAUSTED -> POOL_EXHAUSTED
        }
    }
}

/**
 * Typed error hierarchy for all Scruple eCash SDK operations.
 *
 * Designed for exhaustive `when (e)` error handling in Android and JVM wallets.
 */
sealed class ScrupleError(
    override val message: String,
    cause: Throwable? = null,
) : Exception(message, cause) {

    /** Not enough unspent balance on the target federation (remember to account for fees). */
    class InsufficientBalance(
        val needed: Grains,
        val available: Grains,
        cause: Throwable? = null,
    ) : ScrupleError(
        "Insufficient balance: need ${needed.formatGrains()}, available ${available.formatGrains()}",
        cause,
    )

    /** Incoming deposit/receive would exceed the configured per-federation soft balance cap. */
    class SoftBalanceCapExceeded(
        val federationId: String,
        val current: Grains,
        val incoming: Grains,
        val cap: Grains,
        cause: Throwable? = null,
    ) : ScrupleError(
        "Soft balance cap exceeded for $federationId: " +
            "${current.formatGrains()} + ${incoming.formatGrains()} > ${cap.formatGrains()}",
        cause,
    )

    /** Persisted wallet belongs to a different Scruple network (`mainnet` vs `testnet` vs `devnet`). */
    class NetworkMismatch(
        val expected: String,
        val actual: String,
        cause: Throwable? = null,
    ) : ScrupleError("Network mismatch: expected $expected, got $actual", cause)

    /** Wallet decryption failed (typically an incorrect passphrase) or local encryption error. */
    class CryptoError(detail: String, cause: Throwable? = null) :
        ScrupleError("Wallet encryption/decryption failed: $detail", cause)

    /** Federation ID is not currently joined in this wallet. */
    class UnknownFederation(val federationId: String, cause: Throwable? = null) :
        ScrupleError("Federation not joined: $federationId", cause)

    /** No federation has been joined yet, so a default federation cannot be selected. */
    class NoFederationJoined :
        ScrupleError("No federation joined yet. Call joinFederation(...) first.")

    /** Multiple federations are joined and no explicit `federationId` was provided. */
    class AmbiguousFederation(val joinedFederationIds: List<String>) :
        ScrupleError(
            "Multiple federations are joined (${joinedFederationIds.size}); pass an explicit federationId.",
        )

    /** Federation failed `3M > 2N` quorum safety, `federation_id` verification, or network match. */
    class InvalidFederation(detail: String, cause: Throwable? = null) :
        ScrupleError("Federation identity verification failed: $detail", cause)

    /** Guardian `M-of-N` ML-DSA-65 attestation signature verification failed. */
    class InvalidAttestation(detail: String, cause: Throwable? = null) :
        ScrupleError("ML-DSA-65 quorum attestation verification failed: $detail", cause)

    /** Gateway returned a structured HTTP error response (`code` + `detail`). */
    class ApiError(
        val httpStatus: Int,
        val code: Int,
        val detail: String,
        cause: Throwable? = null,
    ) : ScrupleError("Gateway API error (HTTP $httpStatus, code $code): $detail", cause)

    /** All guardian gateways were unreachable or returned transport failures. */
    class TransportError(detail: String, cause: Throwable? = null) :
        ScrupleError("Guardian transport error: $detail", cause)

    /** Operation timed out waiting for confirmation or response. */
    class Timeout(detail: String, cause: Throwable? = null) :
        ScrupleError("Timeout: $detail", cause)

    /** Invalid caller argument (bad hex, invalid address, amount below dust floor, etc.). */
    class InvalidArgument(detail: String, cause: Throwable? = null) :
        ScrupleError("Invalid argument: $detail", cause)

    /** Post-quantum HTLC or P2PK lock error (wrong preimage, locktime not reached, etc.). */
    class HtlcError(detail: String, cause: Throwable? = null) :
        ScrupleError("HTLC error: $detail", cause)

    /** Local disk persistence error. */
    class StorageError(detail: String, cause: Throwable? = null) :
        ScrupleError("Storage error: $detail", cause)

    /** The wallet is already open. Close the other [ScrupleWallet] first, or share it. */
    class WalletInUse(val walletDir: String, cause: Throwable? = null) :
        ScrupleError("Wallet is already open: $walletDir", cause)

    /** Seedless prepared receive cannot proceed without unlocking the full wallet seed. */
    class UnlockRequired(
        val reason: UnlockRequiredReason,
        val detail: String,
        cause: Throwable? = null,
    ) : ScrupleError("Wallet unlock required ($reason): $detail", cause)

    /** Winterfell FRI STARK proving/verification error. */
    class ZkError(detail: String, cause: Throwable? = null) :
        ScrupleError("ZK STARK error: $detail", cause)

    /** Malformed gateway response or invalid Merkle subtree proof. */
    class ProtocolError(detail: String, cause: Throwable? = null) :
        ScrupleError("Protocol error: $detail", cause)
}

internal inline fun <T> mapFfiErrors(block: () -> T): T {
    try {
        return block()
    } catch (e: FfiWalletException) {
        throw e.toScrupleError()
    }
}

internal fun FfiWalletException.toScrupleError(): ScrupleError = when (this) {
    is FfiWalletException.InsufficientBalance -> ScrupleError.InsufficientBalance(
        needed = Grains.of(needed),
        available = Grains.of(available),
        cause = this,
    )
    is FfiWalletException.SoftBalanceCapExceeded -> ScrupleError.SoftBalanceCapExceeded(
        federationId = federationId,
        current = Grains.of(currentGrains),
        incoming = Grains.of(incomingGrains),
        cap = Grains.of(capGrains),
        cause = this,
    )
    is FfiWalletException.NetworkMismatch -> ScrupleError.NetworkMismatch(
        expected = expected,
        actual = actual,
        cause = this,
    )
    is FfiWalletException.Crypto -> ScrupleError.CryptoError(detail, this)
    is FfiWalletException.UnknownFederation -> ScrupleError.UnknownFederation(federationId, this)
    is FfiWalletException.InvalidFederation -> ScrupleError.InvalidFederation(detail, this)
    is FfiWalletException.InvalidAttestation -> ScrupleError.InvalidAttestation(detail, this)
    is FfiWalletException.Api -> ScrupleError.ApiError(
        httpStatus = status.toInt(),
        code = code.toInt(),
        detail = detail,
        cause = this,
    )
    is FfiWalletException.Transport -> ScrupleError.TransportError(detail, this)
    is FfiWalletException.Timeout -> ScrupleError.Timeout(detail, this)
    is FfiWalletException.InvalidArgument -> ScrupleError.InvalidArgument(detail, this)
    is FfiWalletException.Htlc -> ScrupleError.HtlcError(detail, this)
    is FfiWalletException.Storage -> ScrupleError.StorageError(detail, this)
    is FfiWalletException.WalletInUse -> ScrupleError.WalletInUse(walletDir, this)
    is FfiWalletException.UnlockRequired -> ScrupleError.UnlockRequired(
        reason = UnlockRequiredReason.fromFfi(reason),
        detail = detail,
        cause = this,
    )
    is FfiWalletException.Zk -> ScrupleError.ZkError(detail, this)
    is FfiWalletException.Core -> ScrupleError.ProtocolError(detail, this)
    is FfiWalletException.InvalidResponse -> ScrupleError.ProtocolError(detail, this)
    is FfiWalletException.InvalidSubtree -> ScrupleError.ProtocolError(detail, this)
}
