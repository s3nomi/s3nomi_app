package com.s3nomi.app

import android.content.Context
import android.content.SharedPreferences
import java.io.IOException
import java.security.KeyStore

internal class AndroidKeystoreHandler internal constructor(
    private val preferencesProvider: () -> SharedPreferences,
    private val keyAliasDeleter: () -> Unit = { deleteAndroidKeyStoreAlias() },
    private val valueToUtf8: (String) -> ByteArray = { value ->
        value.toByteArray(Charsets.UTF_8)
    },
) {
    constructor(context: Context) : this(
        preferencesProvider = {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        },
        keyAliasDeleter = { deleteAndroidKeyStoreAlias() },
    )

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "com.s3nomi.app.keystore_master_v1"
        private const val PREFS_NAME = "com.s3nomi.app.keystore_blobs_v1"

        private fun deleteAndroidKeyStoreAlias() {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        }
    }

    private val lock = Any()

    fun writeSecret(account: String, value: String) {
        synchronized(lock) {
            val plain = valueToUtf8(value)
            try {
                val prefs = preferencesProvider()
                scrubLegacyEntryLocked(prefs, account)
                throw IOException(
                    "Android Keystore secret storage is disabled; wipe-only legacy scrubber active",
                )
            } finally {
                plain.fill(0)
            }
        }
    }

    fun readSecret(account: String): String? {
        synchronized(lock) {
            val prefs = preferencesProvider()
            scrubLegacyEntryLocked(prefs, account)
            return null
        }
    }

    fun deleteSecret(account: String): Boolean {
        synchronized(lock) {
            val prefs = preferencesProvider()
            return scrubLegacyEntryLocked(prefs, account)
        }
    }

    private fun scrubLegacyEntryLocked(prefs: SharedPreferences, account: String): Boolean {
        val existed = prefs.contains(account)
        if (existed) {
            prefs.edit().remove(account).commit()
        }
        if (prefs.all.isEmpty()) {
            try {
                keyAliasDeleter()
            } catch (_: Exception) {
                // Best-effort cleanup of legacy KeyStore master alias.
            }
        }
        return existed
    }
}
