package app.ciphratun.core.crypto

/**
 * Hardware-bound Ciphra master key.
 *
 * Derivation:
 *   pinKey  = Argon2id(PIN, salt)
 *   master  = HKDF-SHA256(ikm = pinKey || hardwareSecret, salt, info)
 *
 * [hardwareSecret] is a 32-byte value that never leaves the Android
 * Keystore / StrongBox (software TEE stand-in on emulators and CI).
 * Without both the PIN *and* this physical device the sealed database
 * stays ciphertext.
 */
object MasterKey {

    const val LENGTH = 32
    const val SALT_LENGTH = 16
    private val INFO = "ciphratun-master-v1".toByteArray(Charsets.US_ASCII)

    fun derive(
        pin: CharArray,
        salt: ByteArray,
        hardwareSecret: ByteArray,
        params: Argon2id.Params = Argon2id.Params.PRODUCTION,
    ): ByteArray {
        require(salt.size >= Argon2idSaltMin) { "salt too short" }
        require(hardwareSecret.size == LENGTH) { "hardware secret must be 32 bytes" }
        val pinBytes = pin.concatToString().toByteArray(Charsets.UTF_8)
        val pinKey = Argon2id.hash(pinBytes, salt, params)
        pinBytes.fill(0)
        val ikm = ByteArray(pinKey.size + hardwareSecret.size)
        pinKey.copyInto(ikm)
        hardwareSecret.copyInto(ikm, pinKey.size)
        val master = Hkdf.sha256(ikm, salt, INFO, LENGTH)
        ConstantTime.wipe(pinKey, ikm)
        return master
    }

    /**
     * Hex-encoded master, the form Ciphra's C ABI expects as a passphrase
     * (NUL-free ASCII that survives the JNI boundary).
     */
    fun derivePassphrase(
        pin: CharArray,
        salt: ByteArray,
        hardwareSecret: ByteArray,
        params: Argon2id.Params = Argon2id.Params.PRODUCTION,
    ): ByteArray {
        val master = derive(pin, salt, hardwareSecret, params)
        val hex = master.joinToString("") { "%02x".format(it) }.toByteArray(Charsets.US_ASCII)
        master.fill(0)
        return hex
    }

    private const val Argon2idSaltMin = 8
}
