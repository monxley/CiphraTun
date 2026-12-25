package app.ciphratun.core.deniability

import app.ciphratun.core.crypto.MemoryHardwareSecretStore
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class PinVaultTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun vault(root: File = tmp.newFolder()): Triple<PinVault, MemoryHardwareSecretStore, MemoryHardwareSecretStore> {
        val hw = MemoryHardwareSecretStore(seed = ByteArray(32) { 1 })
        val realHw = MemoryHardwareSecretStore(seed = ByteArray(32) { 2 })
        return Triple(PinVault(root, hw, realHw), hw, realHw)
    }

    @Test
    fun `real and decoy pins open independent namespaces`() {
        val (vault, _, _) = vault()
        vault.initialize("real-pin".toCharArray(), "decoy-pin".toCharArray())

        val decoy = vault.unlock("decoy-pin".toCharArray())
        val real = vault.unlock("real-pin".toCharArray())
        assertNotNull(decoy)
        assertNotNull(real)
        assertEquals(PinVault.Namespace.DECOY, decoy!!.namespace)
        assertEquals(PinVault.Namespace.REAL, real!!.namespace)
        assertFalse(decoy.masterKey.contentEquals(real.masterKey))
        assertFalse(decoy.dataDir.absolutePath == real.dataDir.absolutePath)
        assertTrue(decoy.dataDir.isDirectory)
        assertTrue(real.dataDir.isDirectory)
    }

    @Test
    fun `wrong pin opens neither namespace`() {
        val (vault, _, _) = vault()
        vault.initialize("real-pin".toCharArray(), "decoy-pin".toCharArray())
        assertNull(vault.unlock("wrong-pin".toCharArray()))
    }

    @Test
    fun `header and namespace pads are high entropy and equal sized`() {
        val root = tmp.newFolder()
        val (vault, _, _) = vault(root)
        vault.initialize("real-pin".toCharArray(), "decoy-pin".toCharArray())

        val header = vault.headerBytes()
        assertEquals(PinVault.HEADER_SIZE, header.size)
        assertTrue("header must not be all zeros", header.any { it != 0.toByte() })
        assertTrue(
            "header should use a wide byte alphabet, unique=${header.toSet().size}",
            header.toSet().size > 64,
        )

        val dirs = root.listFiles()?.filter { it.isDirectory }.orEmpty()
        assertEquals(2, dirs.size)
        val pads = dirs.map { File(it, PinVault.PAD_NAME) }
        assertTrue(pads.all { it.isFile && it.length() == PinVault.NAMESPACE_PAD.toLong() })
        assertEquals(pads[0].length(), pads[1].length())
        // 144-byte headers are too small for a stable Shannon estimate; pool
        // the header with both namespace pads so the check is not flaky.
        val pooled = header + pads[0].readBytes() + pads[1].readBytes()
        assertTrue(
            "vault bytes should look random, entropy=${PinVault.shannonEntropy(pooled)}",
            PinVault.shannonEntropy(pooled) > 7.9,
        )
    }

    @Test
    fun `panic wipe destroys real namespace and falls back to decoy`() {
        val (vault, _, realHw) = vault()
        vault.initialize("real-pin".toCharArray(), "decoy-pin".toCharArray())
        val realBefore = vault.unlock("real-pin".toCharArray())!!
        val realDir = realBefore.dataDir
        File(realDir, "secret-profile").writeText("vless://secret")

        vault.panicWipe()

        assertNull("real PIN must fail after wipe", vault.unlock("real-pin".toCharArray()))
        val decoy = vault.unlock("decoy-pin".toCharArray())
        assertNotNull(decoy)
        assertEquals(PinVault.Namespace.DECOY, decoy!!.namespace)
        assertFalse(File(realDir, "secret-profile").exists())
        // Real hardware secret was destroyed; a fresh one is minted on next create.
        val after = realHw.getOrCreate()
        assertFalse(after.contentEquals(ByteArray(32) { 2 }))
    }

    @Test
    fun `argon2id derived master is stable across unlocks`() {
        val (vault, _, _) = vault()
        vault.initialize("real-pin".toCharArray(), "decoy-pin".toCharArray())
        val a = vault.unlock("real-pin".toCharArray())!!
        val b = vault.unlock("real-pin".toCharArray())!!
        assertArrayEquals(a.masterKey, b.masterKey)
    }
}
