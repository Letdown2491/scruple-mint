package money.scruple.ecash

import java.nio.file.Files
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ScrupleWalletSdkTest {

    @Test
    fun grainsExactArithmeticAndFormatting() {
        assertEquals(Grains(100_000_000L), Grains.ONE_XSL)
        assertEquals(Grains(5_000L), Grains.DUST_FLOOR)
        assertEquals(Grains(150_000_000L), "1.5".xsl)
        assertEquals(Grains(5_000L), "0.00005".xsl)
        assertEquals(Grains(250_000_000L), "℈2.5".xsl)
        assertEquals(Grains(123_456_789L), "1.23456789 XSL".xsl)

        assertEquals("0.0025", 250_000.grains.toXslString())
        assertEquals("0.0025 XSL", 250_000.grains.formatXsl())
        assertEquals("℈0.0025", 250_000.grains.formatXsl(useSymbol = true))
        assertEquals("250,000 grains", 250_000.grains.formatGrains())
        assertEquals("1 grain", 1.grains.formatGrains())

        assertEquals(Grains(75_000L), 50_000.grains + 25_000.grains)
        assertEquals(Grains(25_000L), 50_000.grains - 25_000.grains)
        assertTrue(Grains.DUST_FLOOR.isAtLeastDustFloor)
        assertFalse(4_999.grains.isAtLeastDustFloor)

        assertFailsWith<IllegalArgumentException> { Grains.fromXsl("-1.0") }
        assertFailsWith<IllegalArgumentException> { Grains.fromXsl("0.000000001") }
        assertFailsWith<IllegalArgumentException> { Grains.fromXsl("not-a-number") }
    }

    @Test
    fun offlineMnemonicHtlcAndTokenHelpers() {
        val mnemonic = ScrupleMnemonic.generate()
        assertTrue(ScrupleMnemonic.validate(mnemonic))
        assertEquals(24, ScrupleMnemonic.words(mnemonic).size)
        assertFalse(ScrupleMnemonic.validate("not a valid twenty four word mnemonic phrase"))

        val preimageHex = "ab".repeat(32)
        val digestHex = ScrupleHtlc.computeDigestHex(preimageHex)
        assertEquals(64, digestHex.length)
        assertEquals(digestHex, ScrupleHtlc.computeDigestHex(preimageHex))

        assertFailsWith<ScrupleError.InvalidArgument> {
            ScrupleHtlc.computeDigestHex("abcd")
        }

        assertNull(ScrupleToken.inspectOrNull("scashA_invalid_token_payload"))
        assertFalse(ScrupleToken.isValid("hello world"))
        assertNull(ScrupleToken.extractFromText("no tokens here"))

        assertFalse(ScrupleAddress.isValid("not-an-address", ScrupleNetwork.TESTNET))
    }

    @Test
    fun walletCanOnlyBeOpenOnce() = runTest {
        val walletDir = Files.createTempDirectory("scruple-kotlin-sdk-lock").toFile()
        try {
            val first = ScrupleWallet.create(walletDir, ScrupleNetwork.DEVNET).wallet
            val error = assertFailsWith<ScrupleError.WalletInUse> {
                ScrupleWallet.open(walletDir, ScrupleNetwork.DEVNET)
            }
            assertEquals(walletDir.absolutePath, error.walletDir)
            first.close()
            ScrupleWallet.open(walletDir, ScrupleNetwork.DEVNET).close()
        } finally {
            walletDir.deleteRecursively()
        }
    }

    @Test
    fun walletLifecycleEncryptionReactiveStateAndHtlcInvoice() = runTest {
        val walletDir = Files.createTempDirectory("scruple-kotlin-sdk-test").toFile()
        try {
            assertFalse(ScrupleWallet.exists(walletDir))

            // 1. openOrCreate creates a brand-new encrypted wallet on first launch
            val createdResult = ScrupleWallet.openOrCreate(
                walletDir = walletDir,
                network = ScrupleNetwork.DEVNET,
                passphrase = "super-secret-passphrase",
                defaultSoftCap = "5".xsl,
            )
            val created = assertIs<OpenOrCreateResult.Created>(createdResult)
            assertTrue(ScrupleMnemonic.validate(created.mnemonic))
            assertTrue(ScrupleWallet.exists(walletDir))

            val wallet = created.wallet
            assertEquals(ScrupleNetwork.DEVNET, wallet.network)
            assertEquals(166, wallet.sqisignPubkeyHex.length)
            assertEquals(created.mnemonic, wallet.mnemonic())

            // Reactive StateFlow starts populated
            val initialSnap = wallet.state.value
            assertEquals(ScrupleNetwork.DEVNET, initialSnap.network)
            assertEquals(Grains.ZERO, initialSnap.totalUnspent)
            assertFalse(initialSnap.hasJoinedFederations)
            assertTrue(initialSnap.completedSends.isEmpty())
            assertFalse(wallet.confirmSend("unknown"))
            assertEquals(wallet.sqisignPubkeyHex, initialSnap.sqisignPubkeyHex)

            // Default federation resolution fails clearly before joining any federation
            assertFailsWith<ScrupleError.NoFederationJoined> {
                wallet.balance()
            }

            // Creating a post-quantum HTLC invoice persists locally and produces valid digest
            val invoice = wallet.createHtlcInvoice(25_000.grains)
            assertEquals(25_000.grains, invoice.amount)
            assertEquals(wallet.sqisignPubkeyHex, invoice.receiverPubkeyHex)
            assertEquals(64, invoice.preimageHex.length)
            assertEquals(
                ScrupleHtlc.computeDigestHex(invoice.preimageHex),
                invoice.htlcDigestHex,
            )

            wallet.close()

            // 2. Wrong passphrase fails with typed CryptoError
            assertFailsWith<ScrupleError.CryptoError> {
                ScrupleWallet.open(
                    walletDir = walletDir,
                    network = ScrupleNetwork.DEVNET,
                    passphrase = "wrong-passphrase",
                )
            }

            // 3. Wrong network fails with typed NetworkMismatch
            val mismatch = assertFailsWith<ScrupleError.NetworkMismatch> {
                ScrupleWallet.open(
                    walletDir = walletDir,
                    network = ScrupleNetwork.MAINNET,
                    passphrase = "super-secret-passphrase",
                )
            }
            assertEquals("mainnet", mismatch.expected)
            assertEquals("devnet", mismatch.actual)

            // 4. openOrCreate re-opens the existing wallet cleanly
            val reopenedResult = ScrupleWallet.openOrCreate(
                walletDir = walletDir,
                network = ScrupleNetwork.DEVNET,
                passphrase = "super-secret-passphrase",
            )
            val reopened = assertIs<OpenOrCreateResult.Opened>(reopenedResult)
            assertEquals(created.mnemonic, reopened.wallet.mnemonic())
            assertEquals(initialSnap.sqisignPubkeyHex, reopened.wallet.sqisignPubkeyHex)
            reopened.wallet.close()

            // 5. fromMnemonic initializes a second wallet with identical SQIsign pubkey
            val clonedDir = Files.createTempDirectory("scruple-kotlin-sdk-clone").toFile()
            try {
                val cloned = ScrupleWallet.fromMnemonic(
                    walletDir = clonedDir,
                    network = ScrupleNetwork.DEVNET,
                    mnemonic = created.mnemonic,
                )
                assertEquals(initialSnap.sqisignPubkeyHex, cloned.sqisignPubkeyHex)
                assertNotNull(cloned.refresh())
                cloned.close()
            } finally {
                clonedDir.deleteRecursively()
            }
        } finally {
            walletDir.deleteRecursively()
        }
    }

    @Test
    fun sendReceiptDoesNotPrintItsToken() {
        val swap = SwapReceipt("send_1", 0, listOf(0), "00", 0, 0)
        val receipt = SendReceipt("scashAsecret", Grains.of(1), Grains.of(1), Grains.ZERO, swap)
        assertFalse(receipt.toString().contains("scashAsecret"))
        assertTrue(receipt.toString().contains("send_1"))
    }
}
