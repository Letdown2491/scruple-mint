package money.scruple.ecash

import com.sun.net.httpserver.HttpServer
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.file.Files
import kotlinx.coroutines.test.runTest
import money.scruple.ecash.ffi.FfiConverterTypeFfiFederationInfo
import money.scruple.ecash.ffi.FfiConverterTypeFfiRestoreSummary
import money.scruple.ecash.ffi.FfiConverterTypeFfiSendResult
import money.scruple.ecash.ffi.FfiConverterTypeFfiTokenLockInfo
import money.scruple.ecash.ffi.FfiNetwork
import money.scruple.ecash.ffi.FfiRestoreSummary
import money.scruple.ecash.ffi.FfiSendResult
import money.scruple.ecash.ffi.FfiSentTokenState
import money.scruple.ecash.ffi.FfiSwapReceipt
import money.scruple.ecash.ffi.FfiTokenLockInfo
import money.scruple.ecash.ffi.FfiWalletException
import money.scruple.ecash.ffi.openWallet
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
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

        // Lightning payment hash: plain SHA256(preimage), with no domain tag.
        assertEquals("9a2db2e23f1504cd056606553ac049c5e718e8f9ce9233876df1a7a1821af885", ScrupleHtlc.computeSha256DigestHex(preimageHex))
        assertFailsWith<ScrupleError.InvalidArgument> {
            ScrupleHtlc.computeSha256DigestHex("abcd")
        }
        assertNotEquals(digestHex, ScrupleHtlc.computeSha256DigestHex(preimageHex))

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

            // A zero or negative lock time is refused before anything else is checked.
            for (offset in listOf(0L, -1L, -2_000_000_000L, Long.MIN_VALUE)) {
                assertFailsWith<ScrupleError.InvalidArgument> {
                    wallet.createHtlcNote(25_000.grains, invoice.htlcDigestHex, wallet.sqisignPubkeyHex, offset)
                }
                assertFailsWith<ScrupleError.InvalidArgument> {
                    wallet.createHtlcSha256Note(25_000.grains, invoice.htlcDigestHex, wallet.sqisignPubkeyHex, offset)
                }
            }

            // P2PK refuses negative lock times too, but null and 0 mean "no reclaim" and get past the check.
            val hash = "11".repeat(32)
            for (offset in listOf(-1L, -2_000_000_000L, Long.MIN_VALUE)) {
                assertFailsWith<ScrupleError.InvalidArgument> {
                    wallet.sendP2pk(25_000.grains, wallet.sqisignPubkeyHex, offset)
                }
                assertFailsWith<ScrupleError.InvalidArgument> {
                    wallet.sendP2pkWithContext(25_000.grains, wallet.sqisignPubkeyHex, hash, hash, offset)
                }
            }
            for (offset in listOf(null, 0L)) {
                assertFailsWith<ScrupleError.NoFederationJoined> {
                    wallet.sendP2pk(25_000.grains, wallet.sqisignPubkeyHex, offset)
                }
                assertFailsWith<ScrupleError.NoFederationJoined> {
                    wallet.sendP2pkWithContext(25_000.grains, wallet.sqisignPubkeyHex, hash, hash, offset)
                }
            }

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
    fun pr30SentTokenFfiWireRoundTrip() = runTest {
        val walletDir = Files.createTempDirectory("scruple-kotlin-pr30-wire-test").toFile()
        try {
            val mnemonic = ScrupleMnemonic.generate()
            val fedId = "11".repeat(32)
            val otherFedId = "22".repeat(32)
            val zeroHash = "00".repeat(32)
            val lockHash = "33".repeat(32)

            File(walletDir, "wallet.json").writeText(
                """
                {
                  "format": "plain",
                  "data": {
                    "version": 1,
                    "network": "devnet",
                    "mnemonic": "$mnemonic",
                    "default_soft_balance_cap_grains": 10000000000,
                    "counters": { "next_counters": {} },
                    "send_counters": { "next_counters": {} },
                    "federations": {
                      "$fedId": ${federationRecordJson(fedId, "https://g1.devnet.example")}
                    },
                    "notes": [
                      {
                        "id": "note-active",
                        "fed_id": "$fedId",
                        "tree_id": 1,
                        "leaf_index": 3,
                        "amount": 100000,
                        "lock_hash": "$lockHash",
                        "lock_desc": null,
                        "secret": "${"41".repeat(32)}",
                        "hd_counter": 0,
                        "state": { "status": "UNSPENT" }
                      },
                      {
                        "id": "note-retired",
                        "fed_id": "$fedId",
                        "tree_id": 0,
                        "leaf_index": 2,
                        "amount": 15000,
                        "lock_hash": "$lockHash",
                        "lock_desc": null,
                        "secret": "${"42".repeat(32)}",
                        "hd_counter": 1,
                        "state": { "status": "UNSPENT" }
                      },
                      {
                        "id": "note-pending-send",
                        "fed_id": "$fedId",
                        "tree_id": 1,
                        "leaf_index": 4,
                        "amount": 7000,
                        "lock_hash": "$lockHash",
                        "lock_desc": null,
                        "secret": "${"43".repeat(32)}",
                        "hd_counter": 2,
                        "state": { "status": "PENDING_SEND", "request_id": "req-pending-send-1" }
                      },
                      {
                        "id": "note-pending-melt",
                        "fed_id": "$fedId",
                        "tree_id": 1,
                        "leaf_index": 5,
                        "amount": 9000,
                        "lock_hash": "$lockHash",
                        "lock_desc": null,
                        "secret": "${"44".repeat(32)}",
                        "hd_counter": 3,
                        "state": { "status": "PENDING_MELT", "quote_id": "melt-q-1" }
                      }
                    ],
                    "sent_tokens": {
                      "sent-unclaimed": {
                        "id": "sent-unclaimed",
                        "fed_id": "$fedId",
                        "tree_id": 1,
                        "leaf_index": 10,
                        "amount_grains": 25000,
                        "fee_grains": 100,
                        "memo": "coffee",
                        "token": "scashA_unclaimed_fixture",
                        "nullifier": "${"51".repeat(32)}",
                        "created_unix": 1700000300,
                        "state": "UNCLAIMED",
                        "send_counter": 0,
                        "has_lock_descriptor": false
                      },
                      "sent-claimed": {
                        "id": "sent-claimed",
                        "fed_id": "$fedId",
                        "tree_id": 1,
                        "leaf_index": 9,
                        "amount_grains": 10000,
                        "fee_grains": 100,
                        "memo": "lunch",
                        "token": "scashA_claimed_fixture",
                        "nullifier": "${"52".repeat(32)}",
                        "created_unix": 1700000200,
                        "state": "CLAIMED_BY_RECIPIENT",
                        "send_counter": 1,
                        "has_lock_descriptor": true
                      },
                      "sent-reclaimed": {
                        "id": "sent-reclaimed",
                        "fed_id": "$fedId",
                        "tree_id": 1,
                        "leaf_index": 8,
                        "amount_grains": 8000,
                        "fee_grains": 100,
                        "memo": "refund",
                        "token": "scashA_reclaimed_fixture",
                        "nullifier": "${"53".repeat(32)}",
                        "created_unix": 1700000100,
                        "state": "RECLAIMED_BY_SELF",
                        "send_counter": 2,
                        "has_lock_descriptor": false
                      }
                    },
                    "pending_sends": {
                      "req-pending-send-1": {
                        "request_id": "req-pending-send-1",
                        "fed_id": "$fedId",
                        "suite_id": 1,
                        "gateway_url": "https://g1.devnet.example",
                        "in_tree_id": 1,
                        "out_tree_id": 1,
                        "input_note_ids": ["note-pending-send"],
                        "input_nullifiers": ["${"61".repeat(32)}"],
                        "change_counter": null,
                        "change_amount": 0,
                        "recipient_secret": "${"62".repeat(32)}",
                        "recipient_amount": 6900,
                        "recipient_lock_desc": null,
                        "out_commitments": ["${"63".repeat(32)}"],
                        "bind_digest": "$zeroHash",
                        "recovery_hints": [],
                        "fee_grains": 100,
                        "memo": "in-flight",
                        "recipient_send_counter": 3
                      }
                    }
                  }
                }
                """.trimIndent(),
            )

            // 1. Raw UniFFI RustBuffer round-trip on populated snapshot, balances, and PR #30 methods
            val ffi = openWallet(walletDir.absolutePath, FfiNetwork.DEVNET, null)
            try {
                val snap = ffi.snapshot()
                assertEquals(115_000UL, snap.totalUnspentGrains)
                assertEquals(7_000UL, snap.totalPendingSendGrains)
                assertEquals(25_000UL, snap.totalUnclaimedSentGrains)
                assertEquals(9_000UL, snap.totalPendingMeltGrains)
                assertEquals(15_000UL, snap.totalRetiredTreeGrains)
                assertEquals(1, snap.federations.size)
                assertEquals(4, snap.notes.size)

                // This federation's info has no `supported_lock_tags`, as from a mint without tag 0x03.
                val legacyInfo = snap.federations.single().info
                assertEquals(listOf(1, 2), legacyInfo.toDomain().supportedLockTags)
                assertFalse(legacyInfo.toDomain().supportsSha256Htlc)
                val sha256Info = legacyInfo.copy(supportedLockTags = byteArrayOf(1, 2, 3))
                val liftedInfo = FfiConverterTypeFfiFederationInfo.lift(FfiConverterTypeFfiFederationInfo.lower(sha256Info))
                assertEquals(listOf(1, 2, 3), liftedInfo.toDomain().supportedLockTags)
                assertTrue(liftedInfo.toDomain().supportsSha256Htlc)

                assertFalse(legacyInfo.toDomain().htlcPreimageDisclosure)
                val disclosingInfo = legacyInfo.copy(htlcPreimageDisclosure = true)
                assertTrue(FfiConverterTypeFfiFederationInfo.lift(FfiConverterTypeFfiFederationInfo.lower(disclosingInfo)).toDomain().htlcPreimageDisclosure)

                val snapBal = snap.balances.single()
                assertEquals(fedId, snapBal.federationId)
                assertEquals(115_000UL, snapBal.unspentGrains)
                assertEquals(7_000UL, snapBal.pendingSendGrains)
                assertEquals(25_000UL, snapBal.unclaimedSentGrains)
                assertEquals(9_000UL, snapBal.pendingMeltGrains)
                assertEquals(500_000_000UL, snapBal.softBalanceCapGrains)
                assertEquals(2UL, snapBal.unspentNoteCount)
                assertEquals(1UL, snapBal.retiredTreeNoteCount)
                assertEquals(15_000UL, snapBal.retiredTreeGrains)
                assertEquals(listOf("https://g1.devnet.example"), snapBal.guardianUrls)

                // Verify fields decoded BOTH inside and AFTER sentTokens in FfiWalletSnapshot
                assertEquals(3, snap.sentTokens.size)
                assertEquals("sent-unclaimed", snap.sentTokens[0].id)
                assertEquals(FfiSentTokenState.UNCLAIMED, snap.sentTokens[0].state)
                assertEquals(25_000UL, snap.sentTokens[0].amountGrains)
                assertEquals("coffee", snap.sentTokens[0].memo)
                assertFalse(snap.sentTokens[0].hasLockDescriptor)
                assertEquals("sent-claimed", snap.sentTokens[1].id)
                assertEquals(FfiSentTokenState.CLAIMED_BY_RECIPIENT, snap.sentTokens[1].state)
                assertTrue(snap.sentTokens[1].hasLockDescriptor)
                assertEquals("sent-reclaimed", snap.sentTokens[2].id)
                assertEquals(FfiSentTokenState.RECLAIMED_BY_SELF, snap.sentTokens[2].state)

                val pendingSend = snap.pendingSends.single()
                assertEquals("req-pending-send-1", pendingSend.requestId)
                assertEquals(6_900UL, pendingSend.recipientAmountGrains)
                assertEquals("in-flight", pendingSend.memo)

                // Direct balances() call exercises Vec<FfiFederationBalance> RustBuffer layout
                val directBal = ffi.balances().single()
                assertEquals(snapBal, directBal)

                // Direct PR #30 FfiWallet methods across JNA boundary
                assertEquals(snap.sentTokens, ffi.sentTokens(null))
                assertEquals(snap.sentTokens, ffi.sentTokens(fedId))
                assertTrue(ffi.sentTokens(otherFedId).isEmpty())

                assertFailsWith<FfiWalletException.InvalidArgument> {
                    ffi.dismissSentToken("sent-unclaimed")
                }
                assertTrue(ffi.dismissSentToken("sent-claimed"))
                assertFalse(ffi.dismissSentToken("nonexistent-sent-id"))
                assertEquals(listOf("sent-unclaimed", "sent-reclaimed"), ffi.sentTokens(null).map { it.id })

                assertFailsWith<FfiWalletException.InvalidArgument> {
                    ffi.reclaimSentToken("nonexistent-sent-id")
                }
                assertFailsWith<FfiWalletException.InvalidArgument> {
                    ffi.syncSentTokenStates("not-valid-hex")
                }
            } finally {
                ffi.close()
            }

            // 2. High-level ScrupleWallet API compiles and reads populated wallet without corruption
            val wallet = ScrupleWallet.open(walletDir = walletDir, network = ScrupleNetwork.DEVNET)
            try {
                // Legacy pre-PR-41 wallet.json defaults to confirmed sequential sub-seed allocation.
                assertTrue(wallet.isSubSeedAllocationConfirmed())
                assertEquals(115_000.grains, wallet.state.value.totalUnspent)
                assertEquals(7_000.grains, wallet.state.value.totalPendingSend)
                assertEquals(9_000.grains, wallet.state.value.totalPendingMelt)
                assertEquals(15_000.grains, wallet.state.value.totalRetiredTree)
                assertEquals(115_000.grains, wallet.balance(fedId))
                val bal = wallet.balances().single()
                assertEquals(115_000.grains, bal.unspent)
                assertEquals(9_000.grains, bal.pendingMelt)
                assertEquals(500_000_000.grains, bal.softBalanceCap)
                assertEquals(2L, bal.unspentNoteCount)
                assertEquals(1L, bal.retiredTreeNoteCount)
                assertEquals(15_000.grains, bal.retiredTreeBalance)
            } finally {
                wallet.close()
            }

            // 3. Wire-buffer round-trip checks for FfiSendResult and FfiRestoreSummary PR #30 fields
            val sendResult = FfiSendResult(
                sentId = "sent-123",
                token = "scashA_example_token",
                amountGrains = 25_000UL,
                feeGrains = 100UL,
                changeGrains = 74_900UL,
                swap = FfiSwapReceipt(
                    requestId = "req-123",
                    outTreeId = 1U,
                    leafIndices = listOf(10U, 11U),
                    newRootHex = "bb".repeat(32),
                    epochId = 43UL,
                    epochTimestamp = 1_700_000_400UL,
                ),
            )
            val sendBuf = FfiConverterTypeFfiSendResult.lower(sendResult)
            val liftedSend = FfiConverterTypeFfiSendResult.lift(sendBuf)
            assertEquals(sendResult, liftedSend)
            assertEquals("scashA_example_token", liftedSend.toDomain().token)
            assertEquals(25_000.grains, liftedSend.toDomain().amount)

            val restoreSummary = FfiRestoreSummary(
                federationId = fedId,
                treesScanned = listOf(0U, 1U),
                totalHintsFound = 5UL,
                unspentNotesRestored = 2UL,
                restoredBalanceGrains = 115_000UL,
                unclaimedSentTokensRestored = 1UL,
                unclaimedSentGrains = 25_000UL,
                nextCounters = mapOf(0U to 18U, 1U to 20U),
            )
            val restoreBuf = FfiConverterTypeFfiRestoreSummary.lower(restoreSummary)
            val liftedRestore = FfiConverterTypeFfiRestoreSummary.lift(restoreBuf)
            assertEquals(restoreSummary, liftedRestore)
            assertEquals(115_000.grains, liftedRestore.toDomain().restoredBalance)
            assertEquals(mapOf(0 to 18L, 1 to 20L), liftedRestore.toDomain().nextCounters)
        } finally {
            walletDir.deleteRecursively()
        }
    }

    @Test
    fun sha256HtlcLockWireRoundTrip() {
        val paymentHash = "9a".repeat(32)
        val receiver = "aa".repeat(83)
        val refund = "bb".repeat(83)
        val ffiLock = FfiTokenLockInfo.HtlcSha256(paymentHash, receiver, 1_700_000_000UL, refund)
        val lifted = FfiConverterTypeFfiTokenLockInfo.lift(FfiConverterTypeFfiTokenLockInfo.lower(ffiLock))
        assertEquals(ffiLock, lifted)

        val lock = lifted.toDomain()
        assertEquals(TokenLockInfo.HtlcSha256(paymentHash, receiver, 1_700_000_000L, refund), lock)

        val token = TokenInfo(
            version = 1,
            suiteId = 1,
            federationId = "11".repeat(32),
            gatewayUrl = "https://g1.devnet.example",
            memo = "",
            totalAmount = 25_000.grains,
            noteCount = 1,
            notes = listOf(TokenNoteInfo(treeId = 1, leafIndex = 3L, amount = 25_000.grains, lock = lock)),
        )
        assertTrue(token.hasHtlc)
        assertFalse(token.hasP2pk)
        assertFalse(token.isBearerOnly)
    }

    @Test
    fun sip0003SubSeedGoldenVectorsLifecycleAndGuards() = runTest {
        val phrase = "abandon ".repeat(23) + "art"
        val vectorBSlot1 =
            "xslsubAAQEAAADdpX_NsIenK_CIWQ_HLRGyCgtodNE-VFvfCY84YGHNXLWcRfBX9mbMQwZggJTZOcRZyI6kpfeihbg7KWuUha0QA87XVQ"

        // 1. Offline helpers match SIP-0003 §3.6 Vector B and reject invalid indices/tokens strictly.
        for (badIndex in listOf(0L, -1L, Long.MIN_VALUE, 0x1_0000_0000L)) {
            assertFailsWith<ScrupleError.InvalidArgument> {
                ScrupleSubSeed.deriveFromMnemonic(phrase, badIndex)
            }
        }
        val derived1 = ScrupleSubSeed.deriveFromMnemonic(phrase, 1L)
        assertEquals(ScrupleSubSeed.TOKEN_LENGTH, derived1.length)
        assertEquals(vectorBSlot1, derived1)
        assertTrue(ScrupleSubSeed.isValid(derived1))
        assertFalse(ScrupleSubSeed.isValid(" $derived1"))
        assertFalse(ScrupleSubSeed.isValid("$derived1\n"))
        assertFalse(ScrupleSubSeed.isValid(phrase))

        val maxIndexToken = ScrupleSubSeed.deriveFromMnemonic(phrase, 0xFFFF_FFFFL)
        val maxInfo = ScrupleSubSeed.inspect(maxIndexToken)
        assertEquals(1, maxInfo.version)
        assertEquals(0xFFFF_FFFFL, maxInfo.subseedIndex)

        val info1 = ScrupleSubSeed.inspect(derived1)
        assertEquals(1, info1.version)
        assertEquals(1L, info1.subseedIndex)
        assertNull(ScrupleSubSeed.inspectOrNull("${derived1}A"))
        val badInspect = assertFailsWith<ScrupleError.ProtocolError> {
            ScrupleSubSeed.inspect("${derived1.dropLast(1)}B")
        }
        assertFalse(badInspect.message.contains(derived1))

        // 2. Primary wallet provisioning, confirmation guard, slot status tracking, and redacted toString().
        val rootDir = Files.createTempDirectory("scruple-kotlin-sip0003").toFile()
        try {
            // Freshly created primary wallet starts confirmed and can provision immediately.
            val freshDir = File(rootDir, "fresh")
            val fresh = ScrupleWallet.create(freshDir, ScrupleNetwork.DEVNET).wallet
            try {
                assertTrue(fresh.isSubSeedAllocationConfirmed())
                val firstSlot = fresh.provisionNextSubSeed("fresh-agent")
                assertEquals(1L, firstSlot.subseedIndex)
            } finally {
                fresh.close()
            }

            // Wallet imported from existing words starts unconfirmed and refuses sequential provisioning.
            val primaryDir = File(rootDir, "primary")
            val primary = ScrupleWallet.fromMnemonic(primaryDir, ScrupleNetwork.DEVNET, phrase, passphrase = "p1")
            try {
                assertFalse(primary.isSubSeed)
                assertNull(primary.subseedIndex)
                assertFalse(primary.state.value.isSubSeed)
                assertNull(primary.state.value.subseedIndex)
                assertEquals(phrase, primary.mnemonic())
                assertEquals(phrase, primary.mnemonicOrNull())
                assertFalse(primary.isSubSeedAllocationConfirmed())
                assertFailsWith<ScrupleError.InvalidArgument> { primary.provisionNextSubSeed("blocked") }
                assertFailsWith<ScrupleError.InvalidArgument> { primary.confirmNextSubSeedIndex(0L) }
                assertFailsWith<ScrupleError.InvalidArgument> { primary.confirmNextSubSeedIndex(-1L) }

                assertFailsWith<ScrupleError.InvalidArgument> { primary.deriveSubSeedToken(0L) }
                assertFailsWith<ScrupleError.InvalidArgument> { primary.deriveSubSeedToken(-5L) }
                // Explicit slot 1 derivation records slot 1 and advances next_subseed_index to 2.
                val tok1 = primary.deriveSubSeedToken(1L)
                assertEquals(vectorBSlot1, tok1)
                // Re-exporting already-ACTIVE slot 1 succeeds and returns the same token.
                assertEquals(vectorBSlot1, primary.deriveSubSeedToken(1L))

                // Confirming with minNextIndex=1 stays monotonic at 2 (never collides with slot 1).
                assertEquals(2L, primary.confirmNextSubSeedIndex(1L))
                assertTrue(primary.isSubSeedAllocationConfirmed())

                val prov2 = primary.provisionNextSubSeed("tablet")
                assertEquals(2L, prov2.subseedIndex)
                assertEquals("tablet", prov2.label)
                assertNotEquals(tok1, prov2.token)
                assertFalse(prov2.toString().contains(prov2.token))
                assertTrue(prov2.toString().contains("<redacted>"))

                val slots = primary.provisionedSubSeeds()
                assertEquals(2, slots.size)
                assertEquals(SubSeedSlotStatus.ACTIVE, slots[0].status)
                assertEquals(SubSeedSlotStatus.ACTIVE, slots[1].status)

                // Monotonic status transitions: ACTIVE -> RETIRED -> COMPROMISED; reactivations & downgrades fail.
                val retired2 = primary.setSubSeedStatus(2L, SubSeedSlotStatus.RETIRED, "retiring")
                assertEquals(SubSeedSlotStatus.RETIRED, retired2.status)
                assertFailsWith<ScrupleError.InvalidArgument> {
                    primary.setSubSeedStatus(2L, SubSeedSlotStatus.ACTIVE, "reactivate")
                }
                assertFailsWith<ScrupleError.InvalidArgument> { primary.deriveSubSeedToken(2L) }

                val comp2 = primary.setSubSeedStatus(2L, SubSeedSlotStatus.COMPROMISED, "lost-device")
                assertEquals(SubSeedSlotStatus.COMPROMISED, comp2.status)
                assertEquals("lost-device", comp2.label)
                assertFailsWith<ScrupleError.InvalidArgument> {
                    primary.setSubSeedStatus(2L, SubSeedSlotStatus.ACTIVE)
                }
                assertFailsWith<ScrupleError.InvalidArgument> {
                    primary.setSubSeedStatus(2L, SubSeedSlotStatus.RETIRED)
                }
                assertFailsWith<ScrupleError.InvalidArgument> { primary.deriveSubSeedToken(2L) }

                val primaryPk = primary.sqisignPubkeyHex

                // 3. Sub-seed wallet lifecycle: isolated keys, no mnemonic, refuses nested derivation.
                val sub1Dir = File(rootDir, "sub1")
                val sub1 = ScrupleWallet.fromSubSeed(
                    walletDir = sub1Dir,
                    network = ScrupleNetwork.DEVNET,
                    subSeedToken = tok1,
                    passphrase = "s1",
                    defaultSoftCap = "5".xsl,
                )
                try {
                    assertTrue(sub1.isSubSeed)
                    assertEquals(1L, sub1.subseedIndex)
                    assertTrue(sub1.state.value.isSubSeed)
                    assertEquals(1L, sub1.state.value.subseedIndex)
                    assertFalse(sub1.isSubSeedAllocationConfirmed())
                    assertFailsWith<ScrupleError.InvalidArgument> { sub1.confirmNextSubSeedIndex(1L) }
                    assertNotEquals(primaryPk, sub1.sqisignPubkeyHex)
                    assertNull(sub1.mnemonicOrNull())
                    assertFailsWith<ScrupleError.InvalidArgument> { sub1.mnemonic() }
                    assertFailsWith<ScrupleError.InvalidArgument> { sub1.deriveSubSeedToken(1L) }
                    assertFailsWith<ScrupleError.InvalidArgument> { sub1.provisionNextSubSeed("nested") }
                    assertFailsWith<ScrupleError.InvalidArgument> {
                        sub1.setSubSeedStatus(1L, SubSeedSlotStatus.RETIRED)
                    }

                    // Lock exclusion applies to sub-seed wallets too.
                    assertFailsWith<ScrupleError.WalletInUse> {
                        ScrupleWallet.open(sub1Dir, ScrupleNetwork.DEVNET, passphrase = "s1")
                    }
                    val sub1Pk = sub1.sqisignPubkeyHex
                    sub1.close()

                    // Refuses overwriting existing sub-seed wallet.
                    assertFailsWith<ScrupleError.StorageError> {
                        ScrupleWallet.fromSubSeed(sub1Dir, ScrupleNetwork.DEVNET, tok1, passphrase = "s1")
                    }

                    // Reopening preserves sub-seed identity & pubkey.
                    val reopened = ScrupleWallet.open(sub1Dir, ScrupleNetwork.DEVNET, passphrase = "s1")
                    try {
                        assertTrue(reopened.isSubSeed)
                        assertEquals(1L, reopened.subseedIndex)
                        assertEquals(sub1Pk, reopened.sqisignPubkeyHex)
                        assertNull(reopened.mnemonicOrNull())
                    } finally {
                        reopened.close()
                    }
                } finally {
                    sub1.close()
                }

                // Plaintext sub-seed wallet file must never contain the master mnemonic.
                val sub2Dir = File(rootDir, "sub2")
                val sub2 = ScrupleWallet.fromSubSeed(sub2Dir, ScrupleNetwork.DEVNET, prov2.token)
                try {
                    assertNotEquals(primaryPk, sub2.sqisignPubkeyHex)
                    val diskJson = File(sub2Dir, "wallet.json").readText()
                    assertFalse(diskJson.contains("abandon"))
                    assertFalse(diskJson.contains("\"mnemonic\""))
                } finally {
                    sub2.close()
                }

                // Invalid sub-seed token leaves no directory behind.
                val badDir = File(rootDir, "bad-sub")
                assertFailsWith<ScrupleError.ProtocolError> {
                    ScrupleWallet.fromSubSeed(badDir, ScrupleNetwork.DEVNET, phrase)
                }
                assertFalse(badDir.exists())
            } finally {
                primary.close()
            }
        } finally {
            rootDir.deleteRecursively()
        }
    }

    @Test
    fun sip0002PreparedReceiveSecretsLifecycleGuardsAndRedaction() = runTest {
        assertEquals(32, ScruplePreparedReceiver.MAX_SECRETS)

        val rootDir = Files.createTempDirectory("scruple-kotlin-prepared-receive").toFile()
        try {
            val walletDir = File(rootDir, "wallet")
            val prepDir = File(rootDir, "prepared")
            val created = ScrupleWallet.create(walletDir, ScrupleNetwork.DEVNET)
            val wallet = created.wallet
            try {
                // Target count bounds enforced cleanly in Kotlin before UInt cast.
                val fakeFed = "11".repeat(32)
                for (bad in listOf(0, -1, -100, 33)) {
                    assertFailsWith<ScrupleError.InvalidArgument> {
                        wallet.prepareReceiveSecrets(targetCount = bad, federationId = fakeFed)
                    }
                }
                assertFailsWith<ScrupleError.UnknownFederation> {
                    wallet.prepareReceiveSecrets(targetCount = 4, federationId = fakeFed)
                }
                assertFailsWith<ScrupleError.InvalidArgument> {
                    wallet.importPreparedReceiveJson("{not-valid-json")
                }

                // Redacted toString() on PreparedReceiveBundle and PreparedReceiveReceipt.
                val bundleRedactionCheck = PreparedReceiveBundle(
                    federationId = fakeFed,
                    treeId = 0,
                    secretCount = 1,
                    bundleJson = """{"secret":"deadbeef-secret-material"}""",
                )
                assertFalse(bundleRedactionCheck.toString().contains("deadbeef-secret-material"))
                assertTrue(bundleRedactionCheck.toString().contains("<redacted>"))

                val receiptRedactionCheck = PreparedReceiveReceipt(
                    id = "prx_1",
                    note = WalletNote(
                        id = "pnote_1",
                        federationId = fakeFed,
                        treeId = 0,
                        leafIndex = 0L,
                        amount = 10_000.grains,
                        isHdDerived = true,
                        state = NoteState.Unspent,
                    ),
                    swap = SwapReceipt(
                        requestId = "rx_1",
                        outTreeId = 0,
                        leafIndices = listOf(0L),
                        newRootHex = "aa".repeat(32),
                        epochId = 1L,
                        epochTimestamp = 1_700_000_000L,
                    ),
                    counter = 0L,
                    inTreeId = 0,
                    receiptJson = """{"secret":"cafebabe-receipt-secret"}""",
                )
                assertFalse(receiptRedactionCheck.toString().contains("cafebabe-receipt-secret"))
                assertTrue(receiptRedactionCheck.toString().contains("<redacted>"))
            } finally {
                wallet.close()
            }

            // Build a cryptographically valid single-node FederationInfo using a real SQIsign pubkey
            // so we exercise full Kotlin prepareReceiveSecrets -> storeBundle -> refill -> guards!
            val joinedDir = File(rootDir, "joined-wallet")
            val seedWallet = ScrupleWallet.create(joinedDir, ScrupleNetwork.DEVNET)
            val realSqisignPkHex = seedWallet.wallet.sqisignPubkeyHex
            val joinedMnemonic = seedWallet.mnemonic
            seedWallet.wallet.close()
            val mldsaPkBytes = ByteArray(1952) { 0x11 }
            val mldsaPkHex = mldsaPkBytes.joinToString("") { "%02x".format(it) }
            val sqisignPkBytes = realSqisignPkHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            val fedPreimage = "scruple-ecash-fed-v1".toByteArray() +
                byteArrayOf(1, 1, 1) +
                byteArrayOf(0xA0.toByte(), 0x07, 0x00, 0x00) + // 1952u32 LE
                mldsaPkBytes +
                sqisignPkBytes +
                sqisignPkBytes
            val validFedId = ScrupleToken.blake3Hex(fedPreimage)
            File(joinedDir, "wallet.json").writeText(
                """
                {
                  "format": "plain",
                  "data": {
                    "version": 1,
                    "network": "devnet",
                    "mnemonic": "$joinedMnemonic",
                    "default_soft_balance_cap_grains": 10000000000,
                    "counters": { "next_counters": {} },
                    "send_counters": { "next_counters": {} },
                    "federations": {
                      "$validFedId": {
                        "info": {
                          "federation_id": "$validFedId",
                          "network": "devnet",
                          "suite_id": 1,
                          "status": "ACTIVE",
                          "migration_target_fed_id": null,
                          "migration_deadline_unix": null,
                          "custody": {
                            "mode": "single_node_dev",
                            "threshold": 1,
                            "guardians_total": 1,
                            "guardians": [
                              {
                                "guardian_id": 0,
                                "name": "g0",
                                "url": "http://127.0.0.1:9",
                                "mldsa65_pk": "$mldsaPkHex",
                                "cold_master_pk": "$realSqisignPkHex",
                                "hot_master_pk": "$realSqisignPkHex"
                              }
                            ],
                            "cold_vault_addrs": [],
                            "hot_pool_addrs": [],
                            "hot_pool_cap_grains": 0,
                            "hot_hourly_rate_limit_grains": 0,
                            "hot_daily_rate_limit_grains": 0,
                            "hot_refill_threshold_grains": 0
                          },
                          "trees": { "active_tree_id": 0, "retired_trees": [] },
                          "fees": { "swap_fee_grains": 1, "min_melt_fee_reserve_grains": 5000 },
                          "limits": {
                            "min_mint_grains": 5000,
                            "max_mint_grains": 1000000000,
                            "min_melt_grains": 5000,
                            "max_melt_grains": 1000000000,
                            "max_stark_proof_bytes": 65536
                          },
                          "l1_policy": {
                            "standard_confirmations": 6,
                            "fast_confirmations": null,
                            "fast_mint_max_grains": 0,
                            "melt_batch_interval_secs": 300,
                            "melt_timeout_secs": 3600,
                            "late_deposit_monitor_secs": 86400
                          },
                          "epoch_id": 1,
                          "epoch_timestamp": 1700000000
                        },
                        "guardian_urls": ["http://127.0.0.1:9"],
                        "soft_balance_cap_grains": 500000000,
                        "cached_subtrees": {},
                        "last_attested_epoch_id": 1,
                        "last_attested_epoch_timestamp": 1700000000
                      }
                    },
                    "notes": []
                  }
                }
                """.trimIndent(),
            )
            val joinedWallet = ScrupleWallet.open(joinedDir, ScrupleNetwork.DEVNET)
            val bundle1: PreparedReceiveBundle
            try {
                bundle1 = joinedWallet.prepareReceiveSecrets(targetCount = 3, federationId = validFedId)
                assertEquals(validFedId, bundle1.federationId)
                assertEquals(0, bundle1.treeId)
                assertEquals(3, bundle1.secretCount)
                assertFalse(bundle1.toString().contains("\"secret\""))

                // Refill idempotency: repeated prepare returns identical counters/secrets (no gap explosion).
                val bundle2 = joinedWallet.prepareReceiveSecrets(targetCount = 3, federationId = validFedId)
                assertEquals(bundle1, bundle2)
            } finally {
                joinedWallet.close()
            }

            // Seedless ScruplePreparedReceiver lifecycle, bundle ingestion, dedup, and exclusive lock.
            val receiver = ScruplePreparedReceiver.openOrCreate(
                storeDir = prepDir,
                network = ScrupleNetwork.DEVNET,
                passphrase = "prep-keystore-pass",
            )
            try {
                assertEquals(ScrupleNetwork.DEVNET, receiver.network)
                assertEquals(3, receiver.storeBundle(bundle1))
                assertEquals(0, receiver.storeBundle(bundle1))
                assertEquals(3, receiver.availableSecretCount(validFedId))
                assertEquals(3, receiver.availableSecretCount(validFedId, treeId = 0))
                assertEquals(0, receiver.availableSecretCount(validFedId, treeId = 1))
                assertTrue(receiver.pendingReceipts().isEmpty())

                // Negative treeId refused cleanly in Kotlin.
                assertFailsWith<ScrupleError.InvalidArgument> {
                    receiver.availableSecretCount(validFedId, treeId = -1)
                }

                // Invalid bundle JSON refused cleanly.
                assertFailsWith<ScrupleError.InvalidArgument> {
                    receiver.storeBundleJson("{bad")
                }

                // Exclusive lock prevents concurrent open of the same prepared store.
                assertFailsWith<ScrupleError.WalletInUse> {
                    ScruplePreparedReceiver.openOrCreate(
                        storeDir = prepDir,
                        network = ScrupleNetwork.DEVNET,
                        passphrase = "prep-keystore-pass",
                    )
                }

                // Convenience importFromPreparedReceiver works cleanly when empty.
                val reopenJoined = ScrupleWallet.open(joinedDir, ScrupleNetwork.DEVNET)
                try {
                    assertTrue(reopenJoined.importFromPreparedReceiver(receiver).isEmpty())
                } finally {
                    reopenJoined.close()
                }
            } finally {
                receiver.close()
            }

            // Wrong passphrase & wrong network refused on reopen.
            assertFailsWith<ScrupleError.CryptoError> {
                ScruplePreparedReceiver.openOrCreate(prepDir, ScrupleNetwork.DEVNET, passphrase = "wrong")
            }
            assertFailsWith<ScrupleError.NetworkMismatch> {
                ScruplePreparedReceiver.openOrCreate(prepDir, ScrupleNetwork.MAINNET, passphrase = "prep-keystore-pass")
            }

            // Reopening succeeds cleanly after close.
            val reopened = ScruplePreparedReceiver.openOrCreate(prepDir, ScrupleNetwork.DEVNET, passphrase = "prep-keystore-pass")
            try {
                assertEquals(ScrupleNetwork.DEVNET, reopened.network)
                assertTrue(reopened.pendingReceiveKeys().isEmpty())
                assertFalse(reopened.abandonPending("nonexistent-key", force = false))
                assertFalse(reopened.abandonPending("nonexistent-key", force = true))
                val recovered = reopened.recoverPending()
                assertTrue(recovered.recoveredReceipts.isEmpty())
                assertTrue(recovered.abandonedKeys.isEmpty())
                assertTrue(recovered.errors.isEmpty())
            } finally {
                reopened.close()
            }

            // Explicit pendingReceiveKeys() + abandonPending(key, force = true) wire round-trip
            // on a synthetic WAL fixture: removes WAL while permanently retaining consumed counter!
            val walDir = File(rootDir, "prepared-wal-abandon")
            val walKey = "$validFedId:0:${"aa".repeat(32)}"
            File(walDir, "prepared_receive.json").apply {
                parentFile.mkdirs()
                writeText(
                    """
                    {
                      "format": "plain",
                      "data": {
                        "version": 1,
                        "network": "devnet",
                        "federations": {},
                        "available_secrets": [],
                        "consumed_counters": {
                          "$validFedId:0": [0]
                        },
                        "pending_receives": {
                          "$walKey": {
                            "fed_id": "$validFedId",
                            "in_tree_id": 0,
                            "out_tree_id": 0,
                            "counter": 0,
                            "secret": "${"bb".repeat(32)}",
                            "request_id": "rx_00112233445566778899aabb",
                            "token_str": "scashA_synthetic",
                            "fee_grains": 1,
                            "out_amount": 9999,
                            "input_nullifiers": ["${"aa".repeat(32)}"],
                            "out_commitments": ["${"cc".repeat(32)}"],
                            "bind_digest": "${"dd".repeat(32)}",
                            "recovery_hints": []
                          }
                        },
                        "completed_receives": {},
                        "pending_receipts": {},
                        "next_local_seq": 1
                      }
                    }
                    """.trimIndent(),
                )
            }
            val walReceiver = ScruplePreparedReceiver.openOrCreate(walDir, ScrupleNetwork.DEVNET)
            try {
                assertEquals(listOf(walKey), walReceiver.pendingReceiveKeys())
                assertTrue(walReceiver.abandonPending(walKey, force = true))
                assertTrue(walReceiver.pendingReceiveKeys().isEmpty())
                assertFalse(walReceiver.abandonPending(walKey, force = true))
                // Re-storing bundle1 (counters 0, 1, 2) MUST NOT re-add consumed counter 0!
                assertEquals(2, walReceiver.storeBundle(bundle1))
                assertEquals(2, walReceiver.availableSecretCount(validFedId, treeId = 0))
            } finally {
                walReceiver.close()
            }
        } finally {
            rootDir.deleteRecursively()
        }
    }

    /** A wallet with a real HTLC token, asking a mint played by a local HTTP server. */
    @Test
    fun checkHtlcPreimageReadsTheMintsAnswer() = runTest {
        val fedId = "11".repeat(32)
        val preimage = "77".repeat(32)
        // On federation 11.., locked with tag 0x03 to SHA256(77..), and the same note without a lock.
        val htlcToken = "scashAAQERERERERERERERERERERERERERERERERERERERERERERlodHRwczovL2cxLmRldm5ldC5leGFtcGxlAAEBB6jDAQFVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVc8BA-KUQuYa01Tlywgx4ug1no-1DPAkrVqPQHyPneY733NxIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiII-FNlAAAAADMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzoZU4ng"
        val bearerToken = "scashAAQERERERERERERERERERERERERERERERERERERERERERERlodHRwczovL2cxLmRldm5ldC5leGFtcGxlAAEBB6jDAQBVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVRRwvh0"
        val note = ScrupleToken.inspect(htlcToken).notes.single()
        assertEquals(ScrupleHtlc.computeSha256DigestHex(preimage), assertIs<TokenLockInfo.HtlcSha256>(note.lock).paymentHashHex)

        // What the mint says about the note. It says UNSPENT about the decoys the wallet adds.
        var state = "UNSPENT"
        var revealed: String? = null
        val server = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
        server.createContext("/v1/checkstate") { exchange ->
            val request = exchange.requestBody.readBytes().decodeToString()
            val asked = Regex("[0-9a-f]{64}").findAll(request).map { it.value }.toList()
            val states = asked.joinToString(",") { if (it == note.nullifierHex) "\"$state\"" else "\"UNSPENT\"" }
            val preimages = asked.joinToString(",") { nf -> revealed?.takeIf { nf == note.nullifierHex }?.let { "\"$it\"" } ?: "null" }
            val disclosed = if (revealed == null) "" else ""","preimages":[$preimages]"""
            val answer = """{"tree_id":1,"states":[$states]$disclosed}""".toByteArray()
            exchange.responseHeaders.add("Content-Type", "application/json")
            exchange.sendResponseHeaders(200, answer.size.toLong())
            exchange.responseBody.use { it.write(answer) }
        }
        server.start()

        val walletDir = Files.createTempDirectory("scruple-kotlin-htlc-preimage-test").toFile()
        try {
            File(walletDir, "wallet.json").writeText(
                """
                {
                  "format": "plain",
                  "data": {
                    "version": 1,
                    "network": "devnet",
                    "mnemonic": "${ScrupleMnemonic.generate()}",
                    "default_soft_balance_cap_grains": 10000000000,
                    "counters": { "next_counters": {} },
                    "federations": { "$fedId": ${federationRecordJson(fedId, "http://127.0.0.1:${server.address.port}")} },
                    "notes": []
                  }
                }
                """.trimIndent(),
            )
            ScrupleWallet.open(walletDir = walletDir, network = ScrupleNetwork.DEVNET).use { wallet ->
                assertEquals(HtlcPreimageStatus.Unspent, wallet.checkHtlcPreimage(htlcToken))
                state = "PENDING"
                assertEquals(HtlcPreimageStatus.Pending, wallet.checkHtlcPreimage(htlcToken))
                state = "PRUNED"
                assertEquals(HtlcPreimageStatus.Pruned, wallet.checkHtlcPreimage(htlcToken))
                state = "SPENT"
                assertEquals(HtlcPreimageStatus.SpentWithoutPreimage, wallet.checkHtlcPreimage(htlcToken))
                revealed = preimage
                assertEquals(HtlcPreimageStatus.Claimed(preimage), wallet.checkHtlcPreimage(" $htlcToken\n"))

                // A preimage that doesn't open the lock is refused, not passed on.
                revealed = "78".repeat(32)
                assertFailsWith<ScrupleError.ProtocolError> { wallet.checkHtlcPreimage(htlcToken) }
                assertFailsWith<ScrupleError.InvalidArgument> { wallet.checkHtlcPreimage(bearerToken) }
            }
        } finally {
            server.stop(0)
            walletDir.deleteRecursively()
        }
    }

    /** A federation as `wallet.json` stores it, from a mint without tag 0x03 or preimage disclosure. */
    private fun federationRecordJson(fedId: String, guardianUrl: String): String =
        """
        {
          "info": {
            "federation_id": "$fedId",
            "network": "devnet",
            "suite_id": 1,
            "status": "ACTIVE",
            "migration_target_fed_id": null,
            "migration_deadline_unix": null,
            "custody": {
              "mode": "single_node_dev",
              "threshold": 1,
              "guardians_total": 1,
              "guardians": [],
              "cold_vault_addrs": [],
              "hot_pool_addrs": [],
              "hot_pool_cap_grains": 0,
              "hot_hourly_rate_limit_grains": 0,
              "hot_daily_rate_limit_grains": 0,
              "hot_refill_threshold_grains": 0
            },
            "trees": {
              "active_tree_id": 1,
              "retired_trees": [
                {
                  "tree_id": 0,
                  "final_root": "${"aa".repeat(32)}",
                  "leaf_count": 16,
                  "retired_at_epoch": 10,
                  "sunset_unix": 1800000000
                }
              ]
            },
            "fees": {
              "swap_fee_grains": 100,
              "min_melt_fee_reserve_grains": 5000
            },
            "limits": {
              "min_mint_grains": 5000,
              "max_mint_grains": 1000000000,
              "min_melt_grains": 5000,
              "max_melt_grains": 1000000000,
              "max_stark_proof_bytes": 524288
            },
            "l1_policy": {
              "standard_confirmations": 6,
              "fast_confirmations": null,
              "fast_mint_max_grains": 0,
              "melt_batch_interval_secs": 300,
              "melt_timeout_secs": 3600,
              "late_deposit_monitor_secs": 86400
            },
            "epoch_id": 42,
            "epoch_timestamp": 1700000000
          },
          "guardian_urls": ["$guardianUrl"],
          "soft_balance_cap_grains": 500000000,
          "cached_subtrees": {},
          "last_attested_epoch_id": 42,
          "last_attested_epoch_timestamp": 1700000000
        }
        """.trimIndent()
}
