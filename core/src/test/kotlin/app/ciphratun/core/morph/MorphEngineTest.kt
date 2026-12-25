package app.ciphratun.core.morph

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MorphEngineTest {

    @Test
    fun `wasserstein distance is zero for identical histograms`() {
        val a = Histogram.fromSamples(Histogram.LENGTH_EDGES, listOf(100, 200, 1200, 1200))
        val b = Histogram.fromSamples(Histogram.LENGTH_EDGES, listOf(100, 200, 1200, 1200))
        assertEquals(0.0, Wasserstein.distance(a, b), 1e-9)
    }

    @Test
    fun `wasserstein distance grows as distributions diverge`() {
        val quic = MorphProfile.QUIC_CHROME.lengthTarget
        val vpnLike = Histogram.fromSamples(Histogram.LENGTH_EDGES, List(80) { 1400 })
        val https = MorphProfile.HTTPS_CHROME.lengthTarget
        val dVpn = Wasserstein.distance(vpnLike, quic)
        val dHttps = Wasserstein.distance(https, quic)
        assertTrue("VPN-like constant MTU should sit far from QUIC", dVpn > dHttps)
        assertTrue(dVpn > 0.0)
    }

    @Test
    fun `morphing vpn-like traffic reduces wasserstein distance to quic profile`() {
        val engine = MorphEngine(MorphProfile.QUIC_CHROME)
        val raw = Histogram(Histogram.LENGTH_EDGES)
        val morphed = Histogram(Histogram.LENGTH_EDGES)
        // Classic tunnel fingerprint: almost every packet is a full MTU frame.
        repeat(200) { i ->
            val length = if (i % 17 == 0) 52 else 1400
            raw.observe(length)
            val decisions = engine.shape(MorphEngine.Observation(length, iatMs = 1))
            assertTrue(decisions.isNotEmpty())
            var payload = 0
            for (decision in decisions) {
                assertTrue(decision.padBytes <= MorphProfile.QUIC_CHROME.maxPadBytes)
                assertEquals(0, decision.coverPackets)
                payload += decision.payloadBytes
                morphed.observe(decision.morphedLength)
            }
            assertEquals(length, payload)
        }
        val target = MorphProfile.QUIC_CHROME.lengthTarget
        val before = Wasserstein.distance(raw, target)
        val after = Wasserstein.distance(morphed, target)
        assertTrue(
            "morphing should pull the length histogram toward QUIC (before=$before after=$after)",
            after < before,
        )
        assertEquals(0L, engine.coverPacketsEmitted)
    }

    @Test
    fun `idle ticks never emit cover traffic`() {
        val engine = MorphEngine(MorphProfile.HTTPS_CHROME)
        repeat(50) {
            assertTrue(engine.onIdle().isEmpty())
        }
        assertEquals(0L, engine.packetsMorphed)
        assertEquals(0L, engine.coverPacketsEmitted)
    }

    @Test
    fun `off profile is an identity transform`() {
        val engine = MorphEngine(MorphProfile.OFF)
        val d = engine.morph(MorphEngine.Observation(900, 12))
        assertEquals(900, d.morphedLength)
        assertEquals(0, d.padBytes)
        assertEquals(0, d.delayMs)
    }

    @Test
    fun `https profile is selectable by id and respects delay budget`() {
        val profile = MorphProfile.byId("https-chrome")
        assertEquals("https-chrome", profile.id)
        val engine = MorphEngine(profile)
        repeat(40) { i ->
            val d = engine.morph(MorphEngine.Observation(500, iatMs = 1))
            assertTrue(d.delayMs <= profile.maxDelayMs)
            assertTrue(d.padBytes <= profile.maxPadBytes)
        }
    }
}
