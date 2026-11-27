package com.s3nomi.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.io.IOException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal class AndroidKeystoreHandler(private val context: Context) {
    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "com.s3nomi.app.keystore_master_v1"
        private const val PREFS_NAME = "com.s3nomi.app.keystore_blobs_v1"
        private const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128
        private const val MIN_COMBINED_BYTES = GCM_IV_BYTES + (GCM_TAG_BITS / 8)
    }

    private val lock = Any()

    private fun getOrCreateSecretKey(): SecretKey {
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

    fun writeSecret(account: String, value: String) {
        synchronized(lock) {
            val plain = value.toByteArray(Charsets.UTF_8)
            try {
                val key = getOrCreateSecretKey()
                val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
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
                val encoded = Base64.encodeToString(combined, Base64.NO_WRAP)
                val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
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
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val encoded = prefs.getString(account, null) ?: return null
            return try {
                val combined = Base64.decode(encoded, Base64.NO_WRAP)
                if (combined.size < MIN_COMBINED_BYTES) {
                    prefs.edit().remove(account).commit()
                    return null
                }
                val iv = combined.copyOfRange(0, GCM_IV_BYTES)
                val ciphertext = combined.copyOfRange(GCM_IV_BYTES, combined.size)
                val key = getOrCreateSecretKey()
                val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
                cipher.updateAAD(account.toByteArray(Charsets.UTF_8))
                val plain = cipher.doFinal(ciphertext)
                try {
                    String(plain, Charsets.UTF_8)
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
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val existed = prefs.contains(account)
            prefs.edit().remove(account).commit()
            return existed
        }
    }
}
