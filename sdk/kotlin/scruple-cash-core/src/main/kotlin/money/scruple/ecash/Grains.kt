package money.scruple.ecash

import java.math.BigDecimal
import java.math.RoundingMode
import java.text.NumberFormat
import java.util.Locale

/**
 * Exact integer representation of a Scruple (`XSL` / `℈`) amount in base units (`grains`).
 *
 * `1 XSL = 100,000,000 grains` (8 decimal places).
 * SIP-0002 enforces `0 <= amount < 2^62`, which fits safely inside a signed 64-bit [Long].
 */
@JvmInline
value class Grains(val value: Long) : Comparable<Grains> {
    init {
        require(value >= 0L) { "Grains amount cannot be negative: $value" }
    }

    val isZero: Boolean get() = value == 0L
    val isPositive: Boolean get() = value > 0L
    val isAtLeastDustFloor: Boolean get() = value >= DUST_FLOOR_VALUE

    operator fun plus(other: Grains): Grains = Grains(Math.addExact(value, other.value))

    operator fun minus(other: Grains): Grains {
        require(value >= other.value) {
            "Insufficient grains for subtraction: $value - ${other.value}"
        }
        return Grains(value - other.value)
    }

    operator fun times(factor: Long): Grains {
        require(factor >= 0L) { "Factor cannot be negative: $factor" }
        return Grains(Math.multiplyExact(value, factor))
    }

    override fun compareTo(other: Grains): Int = value.compareTo(other.value)

    fun toULong(): ULong = value.toULong()

    fun toXslBigDecimal(): BigDecimal =
        BigDecimal.valueOf(value).movePointLeft(DECIMALS)

    /**
     * Format as a decimal XSL string (e.g. `"0.0025"` or `"1.00000000"`).
     */
    fun toXslString(stripTrailingZeros: Boolean = true): String {
        val bd = toXslBigDecimal()
        if (!stripTrailingZeros) return bd.toPlainString()
        val stripped = bd.stripTrailingZeros()
        return if (stripped.scale() < 0) {
            stripped.setScale(0, RoundingMode.UNNECESSARY).toPlainString()
        } else {
            stripped.toPlainString()
        }
    }

    /**
     * Format with currency ticker (`"0.0025 XSL"`) or symbol (`"℈0.0025"`).
     */
    fun formatXsl(useSymbol: Boolean = false, stripTrailingZeros: Boolean = true): String {
        val num = toXslString(stripTrailingZeros)
        return if (useSymbol) "$SYMBOL$num" else "$num $TICKER"
    }

    /**
     * Format in grains with grouping separators (e.g. `"250,000 grains"`).
     */
    fun formatGrains(locale: Locale = Locale.US): String {
        val formatted = NumberFormat.getIntegerInstance(locale).format(value)
        return if (value == 1L) "$formatted grain" else "$formatted grains"
    }

    override fun toString(): String = formatXsl()

    companion object {
        const val DECIMALS: Int = 8
        const val PER_XSL_VALUE: Long = 100_000_000L
        const val DUST_FLOOR_VALUE: Long = 5_000L
        const val TICKER: String = "XSL"
        const val SYMBOL: String = "℈"

        val ZERO: Grains = Grains(0L)
        val DUST_FLOOR: Grains = Grains(DUST_FLOOR_VALUE)
        val ONE_XSL: Grains = Grains(PER_XSL_VALUE)

        fun of(value: Long): Grains = Grains(value)

        fun of(value: ULong): Grains {
            require(value <= Long.MAX_VALUE.toULong()) { "Grains value overflows signed Long: $value" }
            return Grains(value.toLong())
        }

        /**
         * Parse a human-entered decimal XSL string (e.g. `"1.5"`, `"0.00005"`, `"1,000.25"`)
         * using exact decimal arithmetic (never floating-point).
         */
        fun fromXsl(xsl: String): Grains {
            val cleaned = xsl.trim()
                .removePrefix(SYMBOL)
                .removeSuffix(TICKER)
                .trim()
                .replace(",", "")
                .replace("_", "")
            require(cleaned.isNotEmpty()) { "XSL amount cannot be blank" }
            val bd = try {
                BigDecimal(cleaned)
            } catch (e: NumberFormatException) {
                throw IllegalArgumentException("Invalid XSL decimal amount: '$xsl'", e)
            }
            return fromXsl(bd)
        }

        fun fromXsl(xsl: BigDecimal): Grains {
            require(xsl.signum() >= 0) { "XSL amount cannot be negative: $xsl" }
            val scaled = xsl.movePointRight(DECIMALS)
            val stripped = scaled.stripTrailingZeros()
            require(stripped.scale() <= 0) {
                "XSL amount '$xsl' exceeds $DECIMALS decimal places (fractional grains are not allowed)"
            }
            val exact = try {
                scaled.longValueExact()
            } catch (e: ArithmeticException) {
                throw IllegalArgumentException("XSL amount '$xsl' overflows 64-bit grains", e)
            }
            return Grains(exact)
        }
    }
}

val Long.grains: Grains get() = Grains(this)
val Int.grains: Grains get() = Grains(this.toLong())
val String.xsl: Grains get() = Grains.fromXsl(this)
