package money.scruple.ecash

import money.scruple.ecash.ffi.blake3HashHex
import money.scruple.ecash.ffi.computeContextSecretHex
import money.scruple.ecash.ffi.computeHtlcDigestHex
import money.scruple.ecash.ffi.computeHtlcSha256DigestHex
import money.scruple.ecash.ffi.deriveSubSeedTokenFromMnemonic
import money.scruple.ecash.ffi.generateMnemonic
import money.scruple.ecash.ffi.inspectSubSeedToken
import money.scruple.ecash.ffi.inspectToken
import money.scruple.ecash.ffi.validateAddress
import money.scruple.ecash.ffi.validateMnemonic
import money.scruple.ecash.ffi.validateSubSeedToken
import money.scruple.ecash.ffi.verifyTokenContext

/** SIP-0003 sub-seed indices are strictly positive unsigned 32-bit integers (`1..=0xFFFF_FFFF`). */
internal fun requireValidSubSeedIndex(subseedIndex: Long): UInt {
    if (subseedIndex < 1L || subseedIndex > 0xFFFF_FFFFL) {
        throw ScrupleError.InvalidArgument(
            "subseedIndex must be in 1..4294967295, got $subseedIndex",
        )
    }
    return subseedIndex.toUInt()
}

/**
 * Offline helpers for parsing, validating, and detecting SIP-0002 `scashA...` bearer tokens
 * before mutating wallet state or hitting the network (e.g. clipboard paste & QR scanner preview).
 */
object ScrupleToken {
    const val PREFIX: String = "scashA"

    private val TOKEN_REGEX = Regex("""scashA[A-Za-z0-9_-]{20,}""")

    /** Strictly decode and verify checksum + payload structure of a `scashA...` token offline. */
    fun inspect(token: String): TokenInfo = mapFfiErrors {
        inspectToken(token.trim()).toDomain()
    }

    /** Same as [inspect], returning `null` instead of throwing on invalid input. */
    fun inspectOrNull(token: String): TokenInfo? = try {
        inspect(token)
    } catch (_: ScrupleError) {
        null
    }

    /** Extract the first valid `scashA...` token embedded in free-form text (clipboard/chat/QR). */
    fun extractFromText(text: String): String? {
        for (match in TOKEN_REGEX.findAll(text)) {
            val candidate = match.value
            if (inspectOrNull(candidate) != null) {
                return candidate
            }
        }
        return null
    }

    /** Quick check whether [text] starts with `scashA` and passes strict offline checksum validation. */
    fun isValid(text: String): Boolean = inspectOrNull(text) != null

    /** Compute raw BLAKE3-256 hex digest over arbitrary bytes. */
    fun blake3Hex(data: ByteArray): String = blake3HashHex(data)

    /** Derive SIP-0002 §3.7 context-bound note secret hex (`scruple-ecash-context-v1`). */
    fun computeContextSecretHex(contextHashHex: String, noteIndex: Int, saltHex: String): String =
        mapFfiErrors {
            computeContextSecretHex(contextHashHex.trim(), noteIndex.toUInt(), saltHex.trim())
        }

    /**
     * Verify that every note `i` in [token] has its secret derived via SIP-0002 §3.7
     * `scruple-ecash-context-v1` from `(contextHashHex, i, saltHex)`. Returns `false` on mismatch
     * or invalid inputs.
     */
    fun verifyContext(token: String, contextHashHex: String, saltHex: String): Boolean = try {
        verifyTokenContext(token.trim(), contextHashHex.trim(), saltHex.trim())
    } catch (_: Exception) {
        false
    }
}

/**
 * Offline Scruple L1 Bech32m address validator (`xsl1...`, `txsl1...`, `dxsl1...`).
 */
object ScrupleAddress {
    /** Strictly validate Bech32m checksum and HRP for [network], throwing [ScrupleError] if invalid. */
    fun validate(address: String, network: ScrupleNetwork): AddressInfo = mapFfiErrors {
        validateAddress(address.trim(), network.toFfi()).toDomain()
    }

    /** Return `true` if [address] is a valid Scruple L1 address for [network]. */
    fun isValid(address: String, network: ScrupleNetwork): Boolean = try {
        validate(address, network)
        true
    } catch (_: ScrupleError) {
        false
    }
}

/**
 * Offline 24-word BIP-39 mnemonic utilities.
 */
object ScrupleMnemonic {
    /** Generate a cryptographically random 24-word BIP-39 mnemonic phrase. */
    fun generate(): String = mapFfiErrors { generateMnemonic() }

    /** Return `true` if [phrase] is a valid 24-word BIP-39 mnemonic with valid checksum. */
    fun validate(phrase: String): Boolean = validateMnemonic(phrase.trim())

    /** Split a mnemonic phrase into normalized lowercase words. */
    fun words(phrase: String): List<String> =
        phrase.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
}

/**
 * Offline HTLC digest helpers.
 */
object ScrupleHtlc {
    /** Compute `BLAKE3("scruple-ecash-htlc-v1" || preimage_32)` as 64 lowercase hex chars. */
    fun computeDigestHex(preimageHex: String): String = mapFfiErrors {
        computeHtlcDigestHex(preimageHex.trim())
    }

    /** Compute `SHA256(preimage_32)`, the Lightning payment hash, as 64 lowercase hex chars. */
    fun computeSha256DigestHex(preimageHex: String): String = mapFfiErrors {
        computeHtlcSha256DigestHex(preimageHex.trim())
    }
}

/**
 * Offline SIP-0003 (`scruple-subseed-v1` / `xslsubA...`) sub-seed derivation and validation helpers.
 *
 * Validation strictly follows SIP-0003 §3.4: leading/trailing whitespace, padding, non-canonical
 * Base64url, wrong length (`!= 105`), invalid checksum, version `!= 1`, `subseedIndex == 0`, and
 * all-zero seeds are rejected. Trim pasted user input explicitly before calling if desired.
 */
object ScrupleSubSeed {
    const val PREFIX: String = "xslsubA"
    const val TOKEN_LENGTH: Int = 105

    /**
     * Derive a SIP-0003 `xslsubA...` provisioning envelope from a 24-word BIP-39 [mnemonic] and
     * slot [subseedIndex] (`1..=4294967295`). Refuses `0`, negative, and out-of-range values.
     */
    fun deriveFromMnemonic(mnemonic: String, subseedIndex: Long): String = mapFfiErrors {
        val index = requireValidSubSeedIndex(subseedIndex)
        deriveSubSeedTokenFromMnemonic(mnemonic.trim(), index)
    }

    /**
     * Strictly validate a SIP-0003 `xslsubA...` envelope offline and return non-secret metadata
     * ([SubSeedInfo.version] and [SubSeedInfo.subseedIndex]) without exposing raw seed bytes.
     */
    fun inspect(token: String): SubSeedInfo = mapFfiErrors {
        inspectSubSeedToken(token).toDomain()
    }

    /** Same as [inspect], returning `null` instead of throwing on invalid input. */
    fun inspectOrNull(token: String): SubSeedInfo? = try {
        inspect(token)
    } catch (_: ScrupleError) {
        null
    }

    /** Return `true` if [token] strictly passes SIP-0003 §3.4 `xslsubA...` validation. */
    fun isValid(token: String): Boolean = validateSubSeedToken(token)
}
