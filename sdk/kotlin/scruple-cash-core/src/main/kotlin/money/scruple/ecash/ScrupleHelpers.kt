package money.scruple.ecash

import money.scruple.ecash.ffi.computeHtlcDigestHex
import money.scruple.ecash.ffi.generateMnemonic
import money.scruple.ecash.ffi.inspectToken
import money.scruple.ecash.ffi.validateAddress
import money.scruple.ecash.ffi.validateMnemonic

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
 * Offline BLAKE3 HTLC digest helper.
 */
object ScrupleHtlc {
    /** Compute `BLAKE3("scruple-ecash-htlc-v1" || preimage_32)` as 64 lowercase hex chars. */
    fun computeDigestHex(preimageHex: String): String = mapFfiErrors {
        computeHtlcDigestHex(preimageHex.trim())
    }
}
