package money.scruple.ecash.android

import android.content.Context
import java.io.File
import money.scruple.ecash.CreatedWallet
import money.scruple.ecash.Grains
import money.scruple.ecash.OpenOrCreateResult
import money.scruple.ecash.RestoredWallet
import money.scruple.ecash.ScrupleNetwork
import money.scruple.ecash.ScrupleWallet

/**
 * Zero-boilerplate Android entry point for [ScrupleWallet].
 *
 * Automatically:
 * - Stores wallet state in app-private `context.filesDir/scruple-ecash/<walletName>`.
 * - Encrypts `wallet.json` at rest using a hardware-backed Android Keystore passphrase
 *   (unless a custom [passphrase] is passed or [useKeystoreEncryption] is disabled).
 * - Resumes interrupted writes/sends/receives/melts on open when [autoRecover] is `true`.
 *
 * Example, run once per app, because only one copy of a wallet can be open at a time:
 * ```kotlin
 * val result = ScrupleAndroidWallet.openOrCreate(context, ScrupleNetwork.TESTNET)
 * val wallet = result.wallet
 * if (result is OpenOrCreateResult.Created) {
 *     // Prompt the user to back up result.mnemonic offline!
 * }
 * ```
 */
object ScrupleAndroidWallet {
    private const val ROOT_DIR_NAME = "scruple-ecash"
    const val DEFAULT_WALLET_NAME = "default"

    /** Resolve the app-private directory for [walletName]. */
    fun walletDir(context: Context, walletName: String = DEFAULT_WALLET_NAME): File =
        File(File(context.applicationContext.filesDir, ROOT_DIR_NAME), walletName)

    /** Return `true` if a wallet named [walletName] already exists on this device. */
    fun exists(context: Context, walletName: String = DEFAULT_WALLET_NAME): Boolean =
        ScrupleWallet.exists(walletDir(context, walletName))

    /** Open an existing wallet or create a brand-new 24-word BIP-39 wallet on first launch. */
    suspend fun openOrCreate(
        context: Context,
        network: ScrupleNetwork,
        walletName: String = DEFAULT_WALLET_NAME,
        passphrase: String? = null,
        useKeystoreEncryption: Boolean = true,
        defaultSoftCap: Grains? = null,
        autoRecover: Boolean = true,
    ): OpenOrCreateResult {
        val resolvedPassphrase = resolvePassphrase(context, walletName, passphrase, useKeystoreEncryption)
        return ScrupleWallet.openOrCreate(
            walletDir = walletDir(context, walletName),
            network = network,
            passphrase = resolvedPassphrase,
            defaultSoftCap = defaultSoftCap,
            autoRecover = autoRecover,
        )
    }

    /** Create a brand-new 24-word BIP-39 wallet in app-private storage. */
    suspend fun create(
        context: Context,
        network: ScrupleNetwork,
        walletName: String = DEFAULT_WALLET_NAME,
        passphrase: String? = null,
        useKeystoreEncryption: Boolean = true,
        defaultSoftCap: Grains? = null,
    ): CreatedWallet {
        val resolvedPassphrase = resolvePassphrase(context, walletName, passphrase, useKeystoreEncryption)
        return ScrupleWallet.create(
            walletDir = walletDir(context, walletName),
            network = network,
            passphrase = resolvedPassphrase,
            defaultSoftCap = defaultSoftCap,
        )
    }

    /** Open an existing wallet from app-private storage. */
    suspend fun open(
        context: Context,
        network: ScrupleNetwork,
        walletName: String = DEFAULT_WALLET_NAME,
        passphrase: String? = null,
        useKeystoreEncryption: Boolean = true,
        autoRecover: Boolean = true,
    ): ScrupleWallet {
        val resolvedPassphrase = resolvePassphrase(context, walletName, passphrase, useKeystoreEncryption)
        return ScrupleWallet.open(
            walletDir = walletDir(context, walletName),
            network = network,
            passphrase = resolvedPassphrase,
            autoRecover = autoRecover,
        )
    }

    /** Restore a wallet from a 24-word BIP-39 mnemonic across one or more federation URLs. */
    suspend fun restore(
        context: Context,
        network: ScrupleNetwork,
        mnemonic: String,
        federationUrls: List<String>,
        walletName: String = DEFAULT_WALLET_NAME,
        passphrase: String? = null,
        useKeystoreEncryption: Boolean = true,
        gapLimit: Int? = null,
    ): RestoredWallet {
        val resolvedPassphrase = resolvePassphrase(context, walletName, passphrase, useKeystoreEncryption)
        return ScrupleWallet.restore(
            walletDir = walletDir(context, walletName),
            network = network,
            mnemonic = mnemonic,
            federationUrls = federationUrls,
            passphrase = resolvedPassphrase,
            gapLimit = gapLimit,
        )
    }

    /** Initialize a new isolated SIP-0003 sub-seed wallet from an `xslsubA...` envelope in app-private storage. */
    suspend fun fromSubSeed(
        context: Context,
        network: ScrupleNetwork,
        subSeedToken: String,
        walletName: String = DEFAULT_WALLET_NAME,
        passphrase: String? = null,
        useKeystoreEncryption: Boolean = true,
        defaultSoftCap: Grains? = null,
    ): ScrupleWallet {
        val resolvedPassphrase = resolvePassphrase(context, walletName, passphrase, useKeystoreEncryption)
        return ScrupleWallet.fromSubSeed(
            walletDir = walletDir(context, walletName),
            network = network,
            subSeedToken = subSeedToken,
            passphrase = resolvedPassphrase,
            defaultSoftCap = defaultSoftCap,
        )
    }

    /** Restore an isolated SIP-0003 sub-seed wallet from an `xslsubA...` envelope across one or more federations. */
    suspend fun restoreFromSubSeed(
        context: Context,
        network: ScrupleNetwork,
        subSeedToken: String,
        federationUrls: List<String>,
        walletName: String = DEFAULT_WALLET_NAME,
        passphrase: String? = null,
        useKeystoreEncryption: Boolean = true,
        gapLimit: Int? = null,
    ): RestoredWallet {
        val resolvedPassphrase = resolvePassphrase(context, walletName, passphrase, useKeystoreEncryption)
        return ScrupleWallet.restoreFromSubSeed(
            walletDir = walletDir(context, walletName),
            network = network,
            subSeedToken = subSeedToken,
            federationUrls = federationUrls,
            passphrase = resolvedPassphrase,
            gapLimit = gapLimit,
        )
    }

    /**
     * Recover a specific SIP-0003 child slot (`subseedIndex >= 1`) directly from a master 24-word
     * BIP-39 mnemonic without persisting the master mnemonic on this device.
     */
    suspend fun restoreSubSeedFromMnemonic(
        context: Context,
        network: ScrupleNetwork,
        mnemonic: String,
        subseedIndex: Long,
        federationUrls: List<String>,
        walletName: String = DEFAULT_WALLET_NAME,
        passphrase: String? = null,
        useKeystoreEncryption: Boolean = true,
        gapLimit: Int? = null,
    ): RestoredWallet {
        val resolvedPassphrase = resolvePassphrase(context, walletName, passphrase, useKeystoreEncryption)
        return ScrupleWallet.restoreSubSeedFromMnemonic(
            walletDir = walletDir(context, walletName),
            network = network,
            mnemonic = mnemonic,
            subseedIndex = subseedIndex,
            federationUrls = federationUrls,
            passphrase = resolvedPassphrase,
            gapLimit = gapLimit,
        )
    }

    private fun resolvePassphrase(
        context: Context,
        walletName: String,
        explicitPassphrase: String?,
        useKeystoreEncryption: Boolean,
    ): String? = when {
        explicitPassphrase != null -> explicitPassphrase
        useKeystoreEncryption -> ScrupleKeystorePassphrase.getOrCreate(context, walletName)
        else -> null
    }
}
