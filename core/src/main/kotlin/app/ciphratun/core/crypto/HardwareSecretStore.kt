package app.ciphratun.core.crypto

/**
 * Abstraction over the device-bound secret that salts every master-key
 * derivation. Android binds this to Keystore / StrongBox; JVM tests and
 * emulators use [MemoryHardwareSecretStore].
 */
interface HardwareSecretStore {
    /** Where the wrapping key actually lives. */
    val backing: Backing

    fun getOrCreate(): ByteArray

    /** Drops the wrapping key. Subsequent [getOrCreate] mints a new secret. */
    fun destroy()

    enum class Backing {
        STRONGBOX,
        TEE,
        SOFTWARE,
    }
}

/** In-memory store used by unit tests and as the last-resort software TEE. */
class MemoryHardwareSecretStore(
    override val backing: HardwareSecretStore.Backing = HardwareSecretStore.Backing.SOFTWARE,
    seed: ByteArray? = null,
) : HardwareSecretStore {
    private var secret: ByteArray? = seed?.copyOf()

    override fun getOrCreate(): ByteArray {
        val existing = secret
        if (existing != null) return existing.copyOf()
        val fresh = ByteArray(MasterKey.LENGTH)
        java.security.SecureRandom().nextBytes(fresh)
        secret = fresh
        return fresh.copyOf()
    }

    override fun destroy() {
        secret?.fill(0)
        secret = null
    }
}
