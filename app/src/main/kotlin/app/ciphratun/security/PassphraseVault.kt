package app.ciphratun.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Holds the Ciphra passphrase for this device.
 *
 * On first launch a 32-byte random passphrase is generated, hex-encoded
 * (so it never contains NUL and survives the C string boundary), and
 * stored wrapped by an AES-256-GCM key living in the hardware Keystore
 * (StrongBox when the device has it). The plaintext passphrase exists
 * only transiently in memory on the way into Argon2id inside the engine.
 *
 * Chain of custody: Keystore (hardware) → unwrap → Argon2id → HKDF →
 * per-table keys — no human-memorable secret, nothing to phish, and the
 * sealed database is unreadable without this physical device.
 */
class PassphraseVault(private val context: Context) {

    /** Returns the passphrase, creating and wrapping it on first use. */
    fun getOrCreate(): ByteArray {
        val file = File(context.filesDir, VAULT_FILE)
        if (file.exists()) {
            return unwrap(file.readBytes())
        }
        val passphrase = ByteArray(32).also { SecureRandom().nextBytes(it) }
            .joinToString("") { "%02x".format(it) }
            .toByteArray(Charsets.US_ASCII)
        val tmp = File(context.filesDir, "$VAULT_FILE.tmp")
        tmp.writeBytes(wrap(passphrase))
        if (!tmp.renameTo(file)) {
            tmp.delete()
            throw IllegalStateException("could not persist vault file")
        }
        return passphrase
    }

    fun exists(): Boolean = File(context.filesDir, VAULT_FILE).exists()

    private fun wrap(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, obtainKey())
        val iv = cipher.iv
        val sealed = cipher.doFinal(plaintext)
        return ByteArray(1 + iv.size + sealed.size).apply {
            this[0] = iv.size.toByte()
            iv.copyInto(this, 1)
            sealed.copyInto(this, 1 + iv.size)
        }
    }

    private fun unwrap(blob: ByteArray): ByteArray {
        val ivLen = blob[0].toInt()
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val sealed = blob.copyOfRange(1 + ivLen, blob.size)
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.DECRYPT_MODE, obtainKey(), GCMParameterSpec(128, iv))
        return cipher.doFinal(sealed)
    }

    private fun obtainKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
        // Prefer StrongBox; silently fall back where absent.
        try {
            generator.init(builder.setIsStrongBoxBacked(true).build())
            return generator.generateKey()
        } catch (_: Exception) {
            generator.init(builder.setIsStrongBoxBacked(false).build())
            return generator.generateKey()
        }
    }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "ciphratun-vault"
        private const val TRANSFORM = "AES/GCM/NoPadding"
        const val VAULT_FILE = "vault.bin"
    }
}
