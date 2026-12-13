package com.s3nomi.app

import android.content.SharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.IOException
import java.lang.reflect.Proxy

class AndroidKeystoreHandlerTest {
    private lateinit var store: MutableMap<String, String>
    private var failNextCommit: Boolean = false
    private var keyAliasDeleteCalls: Int = 0
    private var keyAliasDeleterShouldThrow: Boolean = false
    private lateinit var prefs: SharedPreferences
    private val capturedWriteBuffers = mutableListOf<ByteArray>()
    private lateinit var handler: AndroidKeystoreHandler

    @Before
    fun setUp() {
        store = linkedMapOf()
        failNextCommit = false
        keyAliasDeleteCalls = 0
        keyAliasDeleterShouldThrow = false
        capturedWriteBuffers.clear()

        prefs = createInMemorySharedPreferences(store) { failNextCommit }
        handler = AndroidKeystoreHandler(
            preferencesProvider = { prefs },
            keyAliasDeleter = {
                keyAliasDeleteCalls += 1
                if (keyAliasDeleterShouldThrow) {
                    throw IllegalStateException("simulated keystore provider unavailable")
                }
            },
            valueToUtf8 = { value ->
                value.toByteArray(Charsets.UTF_8).also { capturedWriteBuffers.add(it) }
            },
        )
    }

    @Test
    fun writeSecretRefusesZeroizesPlaintextAndScrubsLegacyBlob() {
        val account = "vault.tenant-alpha.key"
        store[account] = "legacy-encrypted-blob"

        try {
            handler.writeSecret(account, "top-secret-plaintext")
            fail("Expected IOException when AndroidKeystoreHandler storage is disabled")
        } catch (expected: IOException) {
            assertTrue(expected.message?.contains("disabled") == true)
        }

        assertFalse(store.containsKey(account))
        assertEquals(1, keyAliasDeleteCalls)
        assertEquals(1, capturedWriteBuffers.size)
        assertTrue(
            "Plaintext UTF-8 buffer must be zeroed in finally block",
            capturedWriteBuffers.single().all { it == 0.toByte() },
        )
    }

    @Test
    fun writeSecretZeroizesPlaintextEvenIfPreferencesThrow() {
        val failingHandler = AndroidKeystoreHandler(
            preferencesProvider = { throw IllegalStateException("prefs unavailable") },
            keyAliasDeleter = { keyAliasDeleteCalls += 1 },
            valueToUtf8 = { value ->
                value.toByteArray(Charsets.UTF_8).also { capturedWriteBuffers.add(it) }
            },
        )

        try {
            failingHandler.writeSecret("acct", "secret-to-zero")
            fail("Expected IllegalStateException")
        } catch (_: IllegalStateException) {
            // Expected.
        }

        assertEquals(1, capturedWriteBuffers.size)
        assertTrue(capturedWriteBuffers.single().all { it == 0.toByte() })
    }

    @Test
    fun readSecretScrubsPreSeededLegacyBlobAndReturnsNull() {
        val account = "s3_credentials_v1"
        store[account] = "legacy-blob-v1"
        store["vault_derived_key_v1"] = "other-legacy-blob"

        assertNull(handler.readSecret(account))
        assertFalse(store.containsKey(account))
        assertTrue(store.containsKey("vault_derived_key_v1"))
        assertEquals(0, keyAliasDeleteCalls)

        // Removing the last entry triggers keyAliasDeleter best-effort cleanup.
        assertNull(handler.readSecret("vault_derived_key_v1"))
        assertFalse(store.containsKey("vault_derived_key_v1"))
        assertEquals(1, keyAliasDeleteCalls)
    }

    @Test
    fun deleteSecretReturnsExistenceFlagAndCleansAliasOnlyWhenEmpty() {
        assertFalse(handler.deleteSecret("nonexistent"))
        assertEquals(1, keyAliasDeleteCalls)

        store["acct-1"] = "legacy-blob-1"
        store["acct-2"] = "legacy-blob-2"

        assertTrue(handler.deleteSecret("acct-1"))
        assertFalse(store.containsKey("acct-1"))
        assertTrue(store.containsKey("acct-2"))
        assertEquals(1, keyAliasDeleteCalls)

        keyAliasDeleterShouldThrow = true
        assertTrue(handler.deleteSecret("acct-2"))
        assertFalse(store.containsKey("acct-2"))
        assertEquals(2, keyAliasDeleteCalls)
        assertFalse(handler.deleteSecret("acct-2"))
        assertEquals(3, keyAliasDeleteCalls)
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
