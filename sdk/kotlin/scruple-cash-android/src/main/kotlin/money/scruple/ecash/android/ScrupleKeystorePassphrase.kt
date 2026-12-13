package money.scruple.ecash.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Generates and unwraps a strong 256-bit wallet encryption passphrase protected by
 * Android Keystore (AES-256-GCM, hardware-backed on supported devices).
 *
 * The plaintext passphrase never touches disk; only the Keystore-wrapped ciphertext and IV
 * are stored in app-private `SharedPreferences`.
 */
object ScrupleKeystorePassphrase {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    private const val PREFS_NAME = "scruple_ecash_keystore_prefs"
    private const val KEY_ALIAS_PREFIX = "scruple_ecash_wallet_key_"
    private const val PREF_CIPHERTEXT_PREFIX = "wrapped_passphrase_"
    private const val PREF_IV_PREFIX = "wrapped_iv_"

    /**
     * Return the Keystore-protected passphrase for [walletName], creating and sealing a new
     * random 32-byte secret on first call.
     */
    fun getOrCreate(context: Context, walletName: String = "default"): String {
        val appContext = context.applicationContext
        val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val ctKey = "$PREF_CIPHERTEXT_PREFIX$walletName"
        val ivKey = "$PREF_IV_PREFIX$walletName"

        val existingCt = prefs.getString(ctKey, null)
        val existingIv = prefs.getString(ivKey, null)
        val secretKey = getOrCreateKeystoreKey("$KEY_ALIAS_PREFIX$walletName")

        if (existingCt != null && existingIv != null) {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            val spec = GCMParameterSpec(GCM_TAG_BITS, Base64.decode(existingIv, Base64.NO_WRAP))
            cipher.init(Cipher.DECRYPT_MODE, secretKey, spec)
            val plaintext = cipher.doFinal(Base64.decode(existingCt, Base64.NO_WRAP))
            return Base64.encodeToString(plaintext, Base64.NO_WRAP)
        }

        val rawSecret = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        val ciphertext = cipher.doFinal(rawSecret)
        val iv = cipher.iv

        prefs.edit()
            .putString(ctKey, Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            .putString(ivKey, Base64.encodeToString(iv, Base64.NO_WRAP))
            .apply()

        return Base64.encodeToString(rawSecret, Base64.NO_WRAP)
    }

    private fun getOrCreateKeystoreKey(alias: String): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (keyStore.getKey(alias, null) as? SecretKey)?.let { return it }

        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }
}
