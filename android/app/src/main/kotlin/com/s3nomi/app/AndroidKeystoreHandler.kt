package com.s3nomi.app

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.io.IOException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal class AndroidKeystoreHandler internal constructor(
    private val preferencesProvider: () -> SharedPreferences,
    private val secretKeyProvider: () -> SecretKey,
    private val base64Encoder: (ByteArray) -> String = { bytes ->
        Base64.encodeToString(bytes, Base64.NO_WRAP)
    },
    private val base64Decoder: (String) -> ByteArray = { encoded ->
        Base64.decode(encoded, Base64.NO_WRAP)
    },
    private val cipherFactory: () -> Cipher = {
        Cipher.getInstance(CIPHER_TRANSFORMATION)
    },
    private val valueToUtf8: (String) -> ByteArray = { value ->
        value.toByteArray(Charsets.UTF_8)
    },
    private val utf8ToValue: (ByteArray) -> String = { plain ->
        String(plain, Charsets.UTF_8)
    },
) {
    constructor(context: Context) : this(
        preferencesProvider = {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        },
        secretKeyProvider = { getOrCreateAndroidKeyStoreSecretKey() },
    )

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "com.s3nomi.app.keystore_master_v1"
        private const val PREFS_NAME = "com.s3nomi.app.keystore_blobs_v1"
        private const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128
        private const val MIN_COMBINED_BYTES = GCM_IV_BYTES + (GCM_TAG_BITS / 8)

        private fun getOrCreateAndroidKeyStoreSecretKey(): SecretKey {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            val existing = ks.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry
            if (existing != null) {
                return existing.secretKey
            }
            val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
            val spec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build()
            keyGen.init(spec)
            return keyGen.generateKey()
        }
    }

    private val lock = Any()

    fun writeSecret(account: String, value: String) {
        synchronized(lock) {
            val plain = valueToUtf8(value)
            try {
                val key = secretKeyProvider()
                val cipher = cipherFactory()
                cipher.init(Cipher.ENCRYPT_MODE, key)
                cipher.updateAAD(account.toByteArray(Charsets.UTF_8))
                val iv = cipher.iv
                if (iv == null || iv.size != GCM_IV_BYTES) {
                    throw IOException("Unexpected AES-GCM IV size from AndroidKeyStore")
                }
                val ciphertext = cipher.doFinal(plain)
                val combined = ByteArray(GCM_IV_BYTES + ciphertext.size)
                System.arraycopy(iv, 0, combined, 0, GCM_IV_BYTES)
                System.arraycopy(ciphertext, 0, combined, GCM_IV_BYTES, ciphertext.size)
                val encoded = base64Encoder(combined)
                val prefs = preferencesProvider()
                if (!prefs.edit().putString(account, encoded).commit()) {
                    throw IOException("Failed committing encrypted secret to private keystore store")
                }
            } finally {
                plain.fill(0)
            }
        }
    }

    fun readSecret(account: String): String? {
        synchronized(lock) {
            val prefs = preferencesProvider()
            val encoded = prefs.getString(account, null) ?: return null
            return try {
                val combined = base64Decoder(encoded)
                if (combined.size < MIN_COMBINED_BYTES) {
                    prefs.edit().remove(account).commit()
                    return null
                }
                val iv = combined.copyOfRange(0, GCM_IV_BYTES)
                val ciphertext = combined.copyOfRange(GCM_IV_BYTES, combined.size)
                val key = secretKeyProvider()
                val cipher = cipherFactory()
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
                cipher.updateAAD(account.toByteArray(Charsets.UTF_8))
                val plain = cipher.doFinal(ciphertext)
                try {
                    utf8ToValue(plain)
                } finally {
                    plain.fill(0)
                }
            } catch (_: Exception) {
                prefs.edit().remove(account).commit()
                null
            }
        }
    }

    fun deleteSecret(account: String): Boolean {
        synchronized(lock) {
            val prefs = preferencesProvider()
            val existed = prefs.contains(account)
            prefs.edit().remove(account).commit()
            return existed
        }
    }
}
