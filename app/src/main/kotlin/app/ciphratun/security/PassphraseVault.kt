package app.ciphratun.security

import android.content.Context
import app.ciphratun.core.crypto.Argon2id
import app.ciphratun.core.deniability.PinVault
import java.io.File

/**
 * PIN-gated vault in front of the Ciphra namespaces.
 *
 * Chain of custody:
 *   PIN → Argon2id → HKDF with StrongBox/TEE secret → namespace master
 *   → Ciphra (Argon2id inside the engine) → per-table keys.
 *
 * Two PINs open two namespaces. Panic-wipe destroys the real hardware
 * alias and falls back to the decoy profile.
 */
class PassphraseVault(context: Context) {

    private val appContext = context.applicationContext
    val root: File = File(appContext.filesDir, ROOT_DIR).apply { mkdirs() }

    private val sharedHw = AndroidHardwareSecretStore(
        appContext,
        AndroidHardwareSecretStore.ALIAS_SHARED,
        AndroidHardwareSecretStore.BLOB_SHARED,
    )
    private val realHw = AndroidHardwareSecretStore(
        appContext,
        AndroidHardwareSecretStore.ALIAS_REAL,
        AndroidHardwareSecretStore.BLOB_REAL,
    )

    val pinVault = PinVault(
        root = root,
        hardware = sharedHw,
        realHardware = realHw,
        params = Argon2id.Params.PRODUCTION,
    )

    fun initialized(): Boolean = pinVault.initialized()

    fun initialize(realPin: CharArray, decoyPin: CharArray) {
        pinVault.initialize(realPin, decoyPin)
    }

    fun unlock(pin: CharArray): PinVault.Unlock? = pinVault.unlock(pin)

    fun panicWipe() {
        pinVault.panicWipe()
        realHw.destroy()
    }

    fun backingLabel(): String = sharedHw.backing.name

    companion object {
        const val ROOT_DIR = "ciphra-ns"
        const val LEGACY_VAULT = "vault.bin"
        const val LEGACY_DB = "ciphra"
    }
}
