package com.s3nomi.app

import android.content.SharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.IOException
import java.lang.reflect.Proxy
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.Key
import java.security.SecureRandom
import java.security.spec.AlgorithmParameterSpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.CipherSpi
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

class AndroidKeystoreHandlerTest {
    private lateinit var store: MutableMap<String, String>
    private var failNextCommit: Boolean = false
    private lateinit var prefs: SharedPreferences
    private lateinit var secretKey: SecretKey
    private val capturedWriteBuffers = mutableListOf<ByteArray>()
    private val capturedReadBuffers = mutableListOf<ByteArray>()
    private var cipherOverride: (() -> Cipher)? = null
    private lateinit var handler: AndroidKeystoreHandler

    @Before
    fun setUp() {
        store = linkedMapOf()
        failNextCommit = false
        capturedWriteBuffers.clear()
        capturedReadBuffers.clear()
        cipherOverride = null

        val keyBytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
        secretKey = SecretKeySpec(keyBytes, "AES")
        prefs = createInMemorySharedPreferences(store) { failNextCommit }
        handler = createHandler()
    }

    private fun createHandler(): AndroidKeystoreHandler {
        return AndroidKeystoreHandler(
            preferencesProvider = { prefs },
            secretKeyProvider = { secretKey },
            base64Encoder = { bytes -> Base64.getEncoder().encodeToString(bytes) },
            base64Decoder = { encoded -> Base64.getDecoder().decode(encoded) },
            cipherFactory = { cipherOverride?.invoke() ?: Cipher.getInstance("AES/GCM/NoPadding") },
            valueToUtf8 = { value ->
                value.toByteArray(Charsets.UTF_8).also { capturedWriteBuffers.add(it) }
            },
            utf8ToValue = { plain ->
                capturedReadBuffers.add(plain)
                String(plain, Charsets.UTF_8)
            },
        )
    }

    @Test
    fun writeAndReadRoundTripPreservesExactUtf8AndLeadingTrailingWhitespace() {
        val account = "vault.tenant-alpha.key"
        val secret = "  pass phrase — 🔒 \t\n  "

        handler.writeSecret(account, secret)

        val rawBlob = store[account]
        assertNotNull(rawBlob)
        val decoded = Base64.getDecoder().decode(rawBlob!!)
        // [12-byte GCM IV || ciphertext (plain.size) || 16-byte GCM tag]
        assertEquals(12 + secret.toByteArray(Charsets.UTF_8).size + 16, decoded.size)

        assertEquals(secret, handler.readSecret(account))
        assertTrue(capturedWriteBuffers.isNotEmpty())
        assertTrue(capturedWriteBuffers.last().all { it == 0.toByte() })
        assertTrue(capturedReadBuffers.isNotEmpty())
        assertTrue(capturedReadBuffers.last().all { it == 0.toByte() })
    }

    @Test
    fun repeatedWritesUseFreshRandomIvs() {
        val account = "tenant-iv-test"
        handler.writeSecret(account, "identical-secret")
        val first = store[account]

        handler.writeSecret(account, "identical-secret")
        val second = store[account]

        assertNotNull(first)
        assertNotNull(second)
        assertNotEquals(first, second)
        assertEquals("identical-secret", handler.readSecret(account))
    }

    @Test
    fun aadBindingRejectsBlobTransplantedAcrossAccountsAndScrubsEntry() {
        handler.writeSecret("account-a", "super-secret")
        val blob = store["account-a"]
        assertNotNull(blob)

        store["account-b"] = blob!!
        assertNull(handler.readSecret("account-b"))
        assertFalse(store.containsKey("account-b"))
        assertEquals("super-secret", handler.readSecret("account-a"))
    }

    @Test
    fun truncatedBlobAndBitFlipsFailClosedAndRemoveCorruptEntry() {
        val account = "corrupt-test"

        // Truncated (< 28 bytes = 12 IV + 16 tag)
        store[account] = Base64.getEncoder().encodeToString(ByteArray(27))
        assertNull(handler.readSecret(account))
        assertFalse(store.containsKey(account))

        // Invalid Base64
        store[account] = "%%%not-valid-base64%%%"
        assertNull(handler.readSecret(account))
        assertFalse(store.containsKey(account))

        // 1-bit flip in IV / ciphertext / GCM tag
        handler.writeSecret(account, "sensitive-key-material")
        val validBytes = Base64.getDecoder().decode(store[account]!!)
        for (idx in listOf(0, 12, validBytes.lastIndex)) {
            val mutated = validBytes.copyOf()
            mutated[idx] = (mutated[idx].toInt() xor 0x01).toByte()
            store[account] = Base64.getEncoder().encodeToString(mutated)
            assertNull("Expected bit-flip at index $idx to fail GCM authentication", handler.readSecret(account))
            assertFalse("Expected corrupt blob at index $idx to be scrubbed", store.containsKey(account))
        }
    }

    @Test
    fun writeFailureZeroizesPlaintextBufferEvenWhenCommitFails() {
        failNextCommit = true
        try {
            handler.writeSecret("commit-fail", "top-secret-plaintext")
            fail("Expected IOException when SharedPreferences commit returns false")
        } catch (expected: IOException) {
            assertTrue(expected.message?.contains("Failed committing") == true)
        }
        assertFalse(store.containsKey("commit-fail"))
        assertEquals(1, capturedWriteBuffers.size)
        assertTrue(
            "Plaintext UTF-8 buffer must be zeroed in finally block on commit failure",
            capturedWriteBuffers.single().all { it == 0.toByte() },
        )
    }

    @Test
    fun unexpectedIvLengthThrowsAndStillZeroizesPlaintextBuffer() {
        for (badIv in listOf<ByteArray?>(ByteArray(16) { 0x11 }, null)) {
            capturedWriteBuffers.clear()
            cipherOverride = { StubIvCipher(badIv) }
            try {
                handler.writeSecret("bad-iv-account", "secret-to-scrub")
                fail("Expected IOException when Cipher returns IV of size ${badIv?.size}")
            } catch (expected: IOException) {
                assertTrue(expected.message?.contains("Unexpected AES-GCM IV size") == true)
            }
            assertFalse(store.containsKey("bad-iv-account"))
            assertEquals(1, capturedWriteBuffers.size)
            assertTrue(
                "Plaintext UTF-8 buffer must be zeroed in finally block when IV validation throws",
                capturedWriteBuffers.single().all { it == 0.toByte() },
            )
        }
    }

    private class StubIvCipher(returnedIv: ByteArray?) : Cipher(
        StubIvCipherSpi(returnedIv),
        getInstance("AES/GCM/NoPadding").provider,
        "AES/GCM/NoPadding",
    )

    private class StubIvCipherSpi(private val returnedIv: ByteArray?) : CipherSpi() {
        override fun engineSetMode(mode: String?) {}
        override fun engineSetPadding(padding: String?) {}
        override fun engineGetBlockSize(): Int = 16
        override fun engineGetOutputSize(inputLen: Int): Int = inputLen + 16
        override fun engineGetIV(): ByteArray? = returnedIv
        override fun engineGetParameters(): AlgorithmParameters? = null
        override fun engineInit(opmode: Int, key: Key?, random: SecureRandom?) {}
        override fun engineInit(
            opmode: Int,
            key: Key?,
            params: AlgorithmParameterSpec?,
            random: SecureRandom?,
        ) {}
        override fun engineInit(
            opmode: Int,
            key: Key?,
            params: AlgorithmParameters?,
            random: SecureRandom?,
        ) {}
        override fun engineUpdate(input: ByteArray?, inputOffset: Int, inputLen: Int): ByteArray =
            ByteArray(0)
        override fun engineUpdate(
            input: ByteArray?,
            inputOffset: Int,
            inputLen: Int,
            output: ByteArray?,
            outputOffset: Int,
        ): Int = 0
        override fun engineDoFinal(input: ByteArray?, inputOffset: Int, inputLen: Int): ByteArray =
            ByteArray(0)
        override fun engineDoFinal(
            input: ByteArray?,
            inputOffset: Int,
            inputLen: Int,
            output: ByteArray?,
            outputOffset: Int,
        ): Int = 0
        override fun engineUpdateAAD(src: ByteArray?, offset: Int, len: Int) {}
        override fun engineUpdateAAD(src: ByteBuffer?) {}
    }

    @Test
    fun deleteSecretReturnsExistenceFlagAndClearsStoredEntry() {
        assertFalse(handler.deleteSecret("nonexistent"))

        handler.writeSecret("acct-del", "ephemeral-token")
        assertTrue(store.containsKey("acct-del"))

        assertTrue(handler.deleteSecret("acct-del"))
        assertFalse(store.containsKey("acct-del"))
        assertNull(handler.readSecret("acct-del"))
        assertFalse(handler.deleteSecret("acct-del"))
    }

    private fun createInMemorySharedPreferences(
        backing: MutableMap<String, String>,
        shouldFailCommit: () -> Boolean,
    ): SharedPreferences {
        return Proxy.newProxyInstance(
            SharedPreferences::class.java.classLoader,
            arrayOf(SharedPreferences::class.java),
        ) { proxy, method, args ->
            when (method.name) {
                "getString" -> backing[args[0] as String] ?: (args[1] as String?)
                "contains" -> backing.containsKey(args[0] as String)
                "getAll" -> HashMap(backing)
                "edit" -> createEditor(backing, shouldFailCommit)
                "registerOnSharedPreferenceChangeListener",
                "unregisterOnSharedPreferenceChangeListener" -> null
                "toString" -> "InMemorySharedPreferences"
                "hashCode" -> System.identityHashCode(proxy)
                "equals" -> proxy === args?.getOrNull(0)
                else -> throw UnsupportedOperationException("Unexpected SharedPreferences.${method.name}")
            }
        } as SharedPreferences
    }

    private fun createEditor(
        backing: MutableMap<String, String>,
        shouldFailCommit: () -> Boolean,
    ): SharedPreferences.Editor {
        val puts = linkedMapOf<String, String?>()
        val removes = linkedSetOf<String>()
        var clear = false
        var editorProxy: SharedPreferences.Editor? = null
        editorProxy = Proxy.newProxyInstance(
            SharedPreferences.Editor::class.java.classLoader,
            arrayOf(SharedPreferences.Editor::class.java),
        ) { proxy, method, args ->
            when (method.name) {
                "putString" -> {
                    val k = args[0] as String
                    val v = args[1] as String?
                    puts[k] = v
                    removes.remove(k)
                    editorProxy
                }
                "remove" -> {
                    val k = args[0] as String
                    removes.add(k)
                    puts.remove(k)
                    editorProxy
                }
                "clear" -> {
                    clear = true
                    puts.clear()
                    removes.clear()
                    editorProxy
                }
                "commit" -> {
                    if (shouldFailCommit()) {
                        false
                    } else {
                        if (clear) backing.clear()
                        for (k in removes) backing.remove(k)
                        for ((k, v) in puts) {
                            if (v == null) backing.remove(k) else backing[k] = v
                        }
                        true
                    }
                }
                "apply" -> {
                    if (!shouldFailCommit()) {
                        if (clear) backing.clear()
                        for (k in removes) backing.remove(k)
                        for ((k, v) in puts) {
                            if (v == null) backing.remove(k) else backing[k] = v
                        }
                    }
                    null
                }
                "toString" -> "InMemorySharedPreferencesEditor"
                "hashCode" -> System.identityHashCode(proxy)
                "equals" -> proxy === args?.getOrNull(0)
                else -> throw UnsupportedOperationException("Unexpected Editor.${method.name}")
            }
        } as SharedPreferences.Editor
        return editorProxy
    }
}
