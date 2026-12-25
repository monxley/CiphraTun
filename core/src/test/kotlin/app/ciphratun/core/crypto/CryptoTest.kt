package app.ciphratun.core.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CryptoTest {

    @Test
    fun `blake2b empty digest matches RFC 7693`() {
        val digest = Blake2b.digest(ByteArray(0), 64)
        assertEquals(
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419" +
                "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
            digest.joinToString("") { "%02x".format(it) },
        )
    }

    @Test
    fun `argon2id matches RFC 9106 test vector`() {
        val password = ByteArray(32) { 0x01 }
        val salt = ByteArray(16) { 0x02 }
        val secret = ByteArray(8) { 0x03 }
        val ad = ByteArray(12) { 0x04 }
        val tag = Argon2id.hash(
            password, salt,
            Argon2id.Params(memoryKiB = 32, iterations = 3, parallelism = 4, tagLength = 32),
            secret, ad,
        )
        assertEquals(
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
            tag.joinToString("") { "%02x".format(it) },
        )
    }

    @Test
    fun `argon2id pin kdf is deterministic and salt sensitive`() {
        val saltA = ByteArray(16) { 1 }
        val saltB = ByteArray(16) { 2 }
        val pin = "correct horse".toByteArray()
        val a1 = Argon2id.hash(pin, saltA, Argon2id.Params.TEST)
        val a2 = Argon2id.hash(pin, saltA, Argon2id.Params.TEST)
        val b = Argon2id.hash(pin, saltB, Argon2id.Params.TEST)
        assertArrayEquals(a1, a2)
        assertFalse(a1.contentEquals(b))
    }

    @Test
    fun `master key requires both pin and hardware secret`() {
        val salt = ByteArray(16) { 9 }
        val hw1 = ByteArray(32) { 3 }
        val hw2 = ByteArray(32) { 4 }
        val pin = "1234".toCharArray()
        val k1 = MasterKey.derive(pin, salt, hw1, Argon2id.Params.TEST)
        val k1b = MasterKey.derive(pin, salt, hw1, Argon2id.Params.TEST)
        val k2 = MasterKey.derive(pin, salt, hw2, Argon2id.Params.TEST)
        val k3 = MasterKey.derive("9999".toCharArray(), salt, hw1, Argon2id.Params.TEST)
        assertArrayEquals(k1, k1b)
        assertFalse(k1.contentEquals(k2))
        assertFalse(k1.contentEquals(k3))
        assertEquals(32, k1.size)
    }

    @Test
    fun `hkdf sha256 is stable`() {
        val out = Hkdf.sha256(
            ikm = ByteArray(22) { 0x0b },
            salt = ByteArray(13) { it.toByte() },
            info = ByteArray(10) { (0xf0 + it).toByte() },
            length = 42,
        )
        assertEquals(42, out.size)
        // RFC 5869 test case 1
        assertEquals(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            out.joinToString("") { "%02x".format(it) },
        )
    }

    @Test
    fun `memory hardware store destroy forgets the secret`() {
        val store = MemoryHardwareSecretStore(seed = ByteArray(32) { 7 })
        val first = store.getOrCreate()
        store.destroy()
        val second = store.getOrCreate()
        assertFalse(first.contentEquals(second))
        assertTrue(second.size == 32)
    }
}
