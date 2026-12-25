package app.ciphratun.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import app.ciphratun.core.crypto.HardwareSecretStore
import app.ciphratun.core.crypto.MasterKey
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Device-bound 32-byte secret wrapped by Android Keystore.
 *
 * Preference order: StrongBox → TEE (AndroidKeyStore) → software file
 * key. The software path exists so emulators and CI images without a
 * usable Keystore still boot; production devices stay hardware-backed.
 */
class AndroidHardwareSecretStore(
    private val context: Context,
    private val alias: String,
    private val blobName: String,
) : HardwareSecretStore {

    @Volatile
    override var backing: HardwareSecretStore.Backing = HardwareSecretStore.Backing.SOFTWARE
        private set

    override fun getOrCreate(): ByteArray {
        val blob = File(context.filesDir, blobName)
        val key = obtainKey()
        if (blob.exists()) return unwrap(key, blob.readBytes())
        val secret = ByteArray(MasterKey.LENGTH).also { SecureRandom().nextBytes(it) }
        val tmp = File(context.filesDir, "$blobName.tmp")
        tmp.writeBytes(wrap(key, secret))
        if (!tmp.renameTo(blob)) {
            tmp.delete()
            throw IllegalStateException("could not persist hardware secret blob")
        }
        return secret
    }

    override fun destroy() {
        File(context.filesDir, blobName).delete()
        File(context.filesDir, "$blobName.tmp").delete()
        runCatching {
            val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        }
        File(context.filesDir, softwareKeyName()).delete()
    }

    private fun obtainKey(): SecretKey {
        try {
            val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
            (ks.getKey(alias, null) as? SecretKey)?.let {
                backing = if (isStrongBox(ks)) {
                    HardwareSecretStore.Backing.STRONGBOX
                } else {
                    HardwareSecretStore.Backing.TEE
                }
                return it
            }
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
            val builder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
            if (Build.VERSION.SDK_INT >= 28) {
                try {
                    generator.init(builder.setIsStrongBoxBacked(true).build())
                    val key = generator.generateKey()
                    backing = HardwareSecretStore.Backing.STRONGBOX
                    return key
                } catch (_: Exception) {
                    // StrongBox missing or busy; fall through to TEE.
                }
            }
            generator.init(builder.setIsStrongBoxBacked(false).build())
            val key = generator.generateKey()
            backing = HardwareSecretStore.Backing.TEE
            return key
        } catch (_: Exception) {
            backing = HardwareSecretStore.Backing.SOFTWARE
            return softwareKey()
        }
    }

    private fun isStrongBox(ks: KeyStore): Boolean {
        if (Build.VERSION.SDK_INT < 31) return backing == HardwareSecretStore.Backing.STRONGBOX
        return try {
            val secretKey = ks.getKey(alias, null) as SecretKey
            val factory = javax.crypto.SecretKeyFactory.getInstance(secretKey.algorithm, KEYSTORE)
            val info = factory.getKeySpec(secretKey, android.security.keystore.KeyInfo::class.java)
                as android.security.keystore.KeyInfo
            info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
        } catch (_: Exception) {
            false
        }
    }

    private fun softwareKey(): SecretKey {
        val file = File(context.filesDir, softwareKeyName())
        val bytes = if (file.exists()) {
            file.readBytes()
        } else {
            ByteArray(32).also { SecureRandom().nextBytes(it) }.also { file.writeBytes(it) }
        }
        return javax.crypto.spec.SecretKeySpec(bytes, "AES")
    }

    private fun softwareKeyName(): String = "$blobName.swk"

    private fun wrap(key: SecretKey, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val sealed = cipher.doFinal(plaintext)
        return ByteArray(1 + iv.size + sealed.size).apply {
            this[0] = iv.size.toByte()
            iv.copyInto(this, 1)
            sealed.copyInto(this, 1 + iv.size)
        }
    }

    private fun unwrap(key: SecretKey, blob: ByteArray): ByteArray {
        val ivLen = blob[0].toInt() and 0xff
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val sealed = blob.copyOfRange(1 + ivLen, blob.size)
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        return cipher.doFinal(sealed)
    }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORM = "AES/GCM/NoPadding"
        const val ALIAS_SHARED = "ciphratun-hw"
        const val ALIAS_REAL = "ciphratun-hw-real"
        const val BLOB_SHARED = "hw.bin"
        const val BLOB_REAL = "hw-real.bin"
    }
}
