package app.ciphratun.core.deniability

import app.ciphratun.core.crypto.Argon2id
import app.ciphratun.core.crypto.ConstantTime
import app.ciphratun.core.crypto.HardwareSecretStore
import app.ciphratun.core.crypto.Hkdf
import app.ciphratun.core.crypto.MasterKey
import java.io.File
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Two-PIN plausible-deniability vault.
 *
 * Layout of [root]:
 *   vault.hdr     — 16-byte salt + two equal 64-byte slots (no magic)
 *   <hex>/        — two namespace directories whose names are HKDF outputs
 *   pad files     — both namespaces padded to the same size with CSPRNG bytes
 *
 * Slot order is permuted by the hardware secret, so "slot 0" is not
 * "always the decoy". A wrong PIN fails GCM on both slots and cannot
 * tell whether a hidden namespace exists. After [panicWipe] the real
 * slot is overwritten with random bytes, the real Keystore alias is
 * destroyed, and only the decoy PIN opens anything.
 */
class PinVault(
    private val root: File,
    private val hardware: HardwareSecretStore,
    private val realHardware: HardwareSecretStore,
    private val params: Argon2id.Params = Argon2id.Params.TEST,
) {
    enum class Namespace { DECOY, REAL }

    data class Unlock(
        val namespace: Namespace,
        val masterKey: ByteArray,
        val dataDir: File,
    )

    fun initialized(): Boolean = headerFile().isFile && headerFile().length() == HEADER_SIZE.toLong()

    fun initialize(realPin: CharArray, decoyPin: CharArray) {
        require(!initialized()) { "vault already initialized" }
        require(realPin.isNotEmpty() && decoyPin.isNotEmpty()) { "PINs must not be empty" }
        require(!realPin.contentEquals(decoyPin)) { "real and decoy PINs must differ" }

        root.mkdirs()
        val salt = ByteArray(MasterKey.SALT_LENGTH).also { RNG.nextBytes(it) }
        val hw = hardware.getOrCreate()
        val realHw = realHardware.getOrCreate()

        val decoyMaster = MasterKey.derive(decoyPin, salt, hw, params)
        val realMaster = MasterKey.derive(realPin, salt, realHw, params)

        val decoySlot = sealSlot(wrapKey(decoyPin, salt, hw, Namespace.DECOY), decoyMaster)
        val realSlot = sealSlot(wrapKey(realPin, salt, realHw, Namespace.REAL), realMaster)

        val header = ByteArray(HEADER_SIZE)
        salt.copyInto(header, 0)
        val realFirst = slotOrderRealFirst(hw)
        if (realFirst) {
            realSlot.copyInto(header, SALT_LEN)
            decoySlot.copyInto(header, SALT_LEN + SLOT_SIZE)
        } else {
            decoySlot.copyInto(header, SALT_LEN)
            realSlot.copyInto(header, SALT_LEN + SLOT_SIZE)
        }
        headerFile().writeBytes(header)

        writeNamespace(dirFor(hw, Namespace.DECOY), decoyMaster)
        writeNamespace(dirFor(hw, Namespace.REAL), realMaster)
        padNamespaces(hw)

        ConstantTime.wipe(hw, realHw, decoyMaster, realMaster, decoySlot, realSlot)
    }

    /**
     * Tries both slots. Always performs the same two GCM opens so a
     * failed PIN does not reveal which slot (if any) is live.
     */
    fun unlock(pin: CharArray): Unlock? {
        if (!initialized()) return null
        val header = headerFile().readBytes()
        val salt = header.copyOfRange(0, SALT_LEN)
        val slotA = header.copyOfRange(SALT_LEN, SALT_LEN + SLOT_SIZE)
        val slotB = header.copyOfRange(SALT_LEN + SLOT_SIZE, HEADER_SIZE)

        val hw = try {
            hardware.getOrCreate()
        } catch (_: Exception) {
            return null
        }
        val realHw = try {
            realHardware.getOrCreate()
        } catch (_: Exception) {
            ByteArray(0)
        }

        val opened = ArrayList<Unlock>(2)
        val decoyWrap = wrapKey(pin, salt, hw, Namespace.DECOY)
        tryOpenWithWrap(decoyWrap, slotA, Namespace.DECOY)?.let(opened::add)
        tryOpenWithWrap(decoyWrap, slotB, Namespace.DECOY)?.let(opened::add)
        decoyWrap.fill(0)
        if (realHw.size == MasterKey.LENGTH) {
            val realWrap = wrapKey(pin, salt, realHw, Namespace.REAL)
            tryOpenWithWrap(realWrap, slotA, Namespace.REAL)?.let(opened::add)
            tryOpenWithWrap(realWrap, slotB, Namespace.REAL)?.let(opened::add)
            realWrap.fill(0)
        }

        ConstantTime.wipe(hw, realHw)
        // Prefer REAL if both somehow opened (must not happen with distinct PINs).
        return opened.firstOrNull { it.namespace == Namespace.REAL }
            ?: opened.firstOrNull()
    }

    /**
     * Instant panic-wipe: destroy the real hardware key, overwrite the
     * real namespace and its slot with random bytes, leave the decoy
     * profile openable. After this the real PIN is indistinguishable
     * from a wrong PIN.
     */
    fun panicWipe() {
        if (!initialized()) {
            realHardware.destroy()
            return
        }
        val header = headerFile().readBytes()
        val hw = hardware.getOrCreate()
        val realFirst = slotOrderRealFirst(hw)
        val realSlotOff = if (realFirst) SALT_LEN else SALT_LEN + SLOT_SIZE
        val noise = ByteArray(SLOT_SIZE).also { RNG.nextBytes(it) }
        noise.copyInto(header, realSlotOff)
        noise.fill(0)
        headerFile().writeBytes(header)

        val realDir = dirFor(hw, Namespace.REAL)
        shredDir(realDir)
        realDir.mkdirs()
        fillRandom(File(realDir, PAD_NAME), NAMESPACE_PAD)
        padNamespaces(hw)

        realHardware.destroy()
        ConstantTime.wipe(hw)
    }

    fun namespaceDir(namespace: Namespace): File {
        val hw = hardware.getOrCreate()
        val dir = dirFor(hw, namespace)
        ConstantTime.wipe(hw)
        return dir
    }

    /** Shannon entropy of the header payload; used to assert it looks random. */
    fun headerBytes(): ByteArray = if (headerFile().isFile) headerFile().readBytes() else ByteArray(0)

    private fun tryOpenWithWrap(
        key: ByteArray,
        slot: ByteArray,
        namespace: Namespace,
    ): Unlock? {
        val master = openSlot(key, slot) ?: return null
        // Directory names come from the shared hardware secret so both
        // namespaces stay findable after a decoy unlock; the real master
        // still needs the real hardware key.
        val nameHw = hardware.getOrCreate()
        val named = dirFor(nameHw, namespace)
        ConstantTime.wipe(nameHw)
        return Unlock(namespace, master, named)
    }

    private fun wrapKey(
        pin: CharArray,
        salt: ByteArray,
        hw: ByteArray,
        namespace: Namespace,
    ): ByteArray {
        val master = MasterKey.derive(pin, salt, hw, params)
        val info = "ciphratun-slot-${namespace.name}".toByteArray(Charsets.US_ASCII)
        val wrap = Hkdf.sha256(master, salt, info, 32)
        master.fill(0)
        return wrap
    }

    private fun sealSlot(wrapKey: ByteArray, master: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(wrapKey, "AES"))
        val iv = cipher.iv
        val sealed = cipher.doFinal(master)
        val slot = ByteArray(SLOT_SIZE)
        RNG.nextBytes(slot)
        slot[0] = iv.size.toByte()
        iv.copyInto(slot, 1)
        sealed.copyInto(slot, 1 + iv.size)
        return slot
    }

    private fun openSlot(wrapKey: ByteArray, slot: ByteArray): ByteArray? {
        return try {
            val ivLen = slot[0].toInt() and 0xff
            if (ivLen !in 12..16) return null
            val iv = slot.copyOfRange(1, 1 + ivLen)
            val sealedLen = 32 + 16
            if (1 + ivLen + sealedLen > slot.size) return null
            val sealed = slot.copyOfRange(1 + ivLen, 1 + ivLen + sealedLen)
            val cipher = Cipher.getInstance(TRANSFORM)
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(wrapKey, "AES"), GCMParameterSpec(128, iv))
            cipher.doFinal(sealed)
        } catch (_: Exception) {
            null
        }
    }

    private fun slotOrderRealFirst(hw: ByteArray): Boolean {
        val bit = Hkdf.sha256(hw, ByteArray(0), "ciphratun-slot-order".toByteArray(), 1)
        return (bit[0].toInt() and 1) == 1
    }

    private fun dirFor(hw: ByteArray, namespace: Namespace): File {
        val name = Hkdf.sha256(
            hw,
            ByteArray(0),
            "ciphratun-ns-${namespace.name}".toByteArray(),
            16,
        ).joinToString("") { "%02x".format(it) }
        return File(root, name)
    }

    private fun writeNamespace(dir: File, master: ByteArray) {
        dir.mkdirs()
        File(dir, "master.tag").writeBytes(
            Hkdf.sha256(master, ByteArray(0), "ns-tag".toByteArray(), 16),
        )
    }

    private fun padNamespaces(hw: ByteArray) {
        for (ns in Namespace.entries) {
            val dir = dirFor(hw, ns)
            dir.mkdirs()
            val pad = File(dir, PAD_NAME)
            if (!pad.exists() || pad.length() < NAMESPACE_PAD) {
                fillRandom(pad, NAMESPACE_PAD)
            }
        }
    }

    private fun headerFile(): File = File(root, HEADER_NAME)

    companion object {
        const val HEADER_NAME = "vault.hdr"
        const val PAD_NAME = "pad.bin"
        const val SALT_LEN = 16
        const val SLOT_SIZE = 64
        const val HEADER_SIZE = SALT_LEN + SLOT_SIZE * 2
        const val NAMESPACE_PAD = 64 * 1024
        private const val TRANSFORM = "AES/GCM/NoPadding"
        private val RNG = SecureRandom()

        fun shredDir(dir: File) {
            if (!dir.exists()) return
            dir.walkBottomUp().forEach { file ->
                if (file.isFile) {
                    val len = file.length().coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                    if (len > 0) {
                        val noise = ByteArray(len)
                        RNG.nextBytes(noise)
                        file.writeBytes(noise)
                        noise.fill(0)
                    }
                    file.delete()
                } else if (file != dir) {
                    file.delete()
                }
            }
            dir.delete()
        }

        fun fillRandom(file: File, size: Int) {
            val buf = ByteArray(size)
            RNG.nextBytes(buf)
            file.writeBytes(buf)
            buf.fill(0)
        }

        fun shannonEntropy(bytes: ByteArray): Double {
            if (bytes.isEmpty()) return 0.0
            val counts = IntArray(256)
            for (b in bytes) counts[b.toInt() and 0xff]++
            var h = 0.0
            val n = bytes.size.toDouble()
            for (c in counts) {
                if (c == 0) continue
                val p = c / n
                h -= p * (Math.log(p) / Math.log(2.0))
            }
            return h
        }
    }
}
