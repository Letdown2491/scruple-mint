package money.scruple.ecash

import java.io.Closeable
import java.io.File
import money.scruple.ecash.ffi.FfiPreparedReceiver
import money.scruple.ecash.ffi.maxPreparedReceiveSecrets
import money.scruple.ecash.ffi.openPreparedReceiver

/**
 * Durable, directory-locked **seedless bearer receiver** for SIP-0002 §3.6 Prepared Receive Secrets
 * (Issue #24).
 *
 * Holds ONLY pre-derived one-way receive secrets and pinned verified federation snapshots — ZERO
 * master mnemonic or sub-seed material — allowing locked mobile/desktop apps to accept incoming
 * plain bearer `scashA...` tokens and execute STARK swap-on-receipt immediately without prompting
 * for biometrics or unlocking the wallet seed.
 *
 * Keep its [storeDir] completely separate from [ScrupleWallet]'s directory. On unlock, call
 * [ScrupleWallet.importFromPreparedReceiver] (or [ScrupleWallet.importPreparedReceive] +
 * [acknowledgeImported]) and then [ScrupleWallet.prepareReceiveSecrets] + [storeBundle] to refill.
 *
 * **Threat-model note (SIP-0002 §3.6 / §8.6):** Compromising this store never exposes the master
 * seed, other HD counters, or P2PK/HTLC SQIsign keys, **but** a prepared receive secret remains
 * the permanent bearer spend secret of the note received into it even after verified import into
 * [ScrupleWallet], until that note is later spent or rotated.
 */
class ScruplePreparedReceiver private constructor(
    private val ffi: FfiPreparedReceiver,
) : Closeable {

    /** Active Scruple network (`MAINNET`, `TESTNET`, or `DEVNET`) bound to this store. */
    val network: ScrupleNetwork = ScrupleNetwork.fromFfi(ffi.network())

    /**
     * Merge a [PreparedReceiveBundle] exported by [ScrupleWallet.prepareReceiveSecrets].
     * Deduplicates and never re-adds already-consumed or in-flight counters.
     * Returns the number of newly added unused secrets.
     */
    suspend fun storeBundle(bundle: PreparedReceiveBundle): Int =
        storeBundleJson(bundle.bundleJson)

    /** Same as [storeBundle], accepting a serialized [PreparedReceiveBundle.bundleJson]. */
    suspend fun storeBundleJson(bundleJson: String): Int = mapFfiErrors {
        ffi.storeBundle(bundleJson).toInt()
    }

    /**
     * Return the number of unused prepared receive secrets currently available for [federationId]
     * (on [treeId] if specified, or the pinned snapshot's `activeTreeId` if `null`).
     */
    suspend fun availableSecretCount(
        federationId: String,
        treeId: Int? = null,
    ): Int = mapFfiErrors {
        if (treeId != null && treeId < 0) {
            throw ScrupleError.InvalidArgument("treeId must not be negative, got $treeId")
        }
        ffi.availableSecretCount(federationId.trim(), treeId?.toUInt()).toInt()
    }

    /**
     * Seedlessly swap an incoming **plain bearer** `scashA...` token into a deterministic note
     * recoverable from the wallet's seed.
     *
     * Throws:
     * - [ScrupleError.UnlockRequired] with [UnlockRequiredReason.LOCKED_TOKEN] for P2PK/HTLC notes,
     *   [UnlockRequiredReason.TREE_ROTATED] if `activeTreeId` rotated while locked, or
     *   [UnlockRequiredReason.POOL_EXHAUSTED] when no unused secrets remain.
     * - [ScrupleError.UnknownFederation] if the token's federation is not pinned in this store.
     * - [ScrupleError.SoftBalanceCapExceeded] if the incoming note exceeds the pinned soft cap.
     */
    suspend fun receive(token: String): PreparedReceiveReceipt = mapFfiErrors {
        ffi.receive(token.trim()).toDomain()
    }

    /**
     * Resume any interrupted pre-swap WAL entries persisted on disk, retrying bit-for-bit
     * idempotently without consuming additional prepared receive secrets.
     */
    suspend fun recoverPending(): PreparedRecoverySummary = mapFfiErrors {
        ffi.recoverPending().toDomain()
    }

    /** Return all unacknowledged [PreparedReceiveReceipt]s waiting for verified import on unlock. */
    suspend fun pendingReceipts(): List<PreparedReceiveReceipt> = mapFfiErrors {
        ffi.pendingReceipts().map { it.toDomain() }
    }

    /** Acknowledge receipt IDs already imported into [ScrupleWallet]. */
    suspend fun acknowledgeImported(receiptIds: List<String>): Int = mapFfiErrors {
        ffi.acknowledgeImported(receiptIds).toInt()
    }

    override fun close() {
        ffi.close()
    }

    companion object {
        /** Hard upper bound on unused prepared receive secrets per `(federationId, treeId)` (`32`). */
        val MAX_SECRETS: Int = maxPreparedReceiveSecrets().toInt()

        /**
         * Open or create a directory-locked [ScruplePreparedReceiver] in [storeDir].
         * Throws [ScrupleError.WalletInUse] if another copy holds [storeDir] open.
         */
        suspend fun openOrCreate(
            storeDir: File,
            network: ScrupleNetwork,
            passphrase: String? = null,
        ): ScruplePreparedReceiver = mapFfiErrors {
            val ffi = openPreparedReceiver(storeDir.absolutePath, network.toFfi(), passphrase)
            ScruplePreparedReceiver(ffi)
        }
    }
}
