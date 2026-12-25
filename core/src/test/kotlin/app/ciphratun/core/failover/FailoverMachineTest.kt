package app.ciphratun.core.failover

import app.ciphratun.core.model.Profile
import app.ciphratun.core.model.Protocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FailoverMachineTest {

    private val awg = TransportCandidate(1, TransportKind.AMNEZIA_WG, "10.0.0.1", 51820, "awg")
    private val reality = TransportCandidate(2, TransportKind.VLESS_REALITY, "10.0.0.2", 443, "reality")
    private val xhttp = TransportCandidate(3, TransportKind.XHTTP_CDN, "cdn.example", 443, "xhttp")

    @Test
    fun `classifies amnezia reality and xhttp profiles`() {
        val awgProfile = Profile(
            name = "a", protocol = Protocol.AMNEZIAWG, host = "h", port = 51820, secret = "priv",
        )
        val realityProfile = Profile(
            name = "r", protocol = Protocol.VLESS, host = "h", port = 443, secret = "uuid",
            security = "reality", publicKey = "pk",
        )
        val xhttpProfile = Profile(
            name = "x", protocol = Protocol.VLESS, host = "h", port = 443, secret = "uuid",
            network = "xhttp", security = "tls",
        )
        assertEquals(TransportKind.AMNEZIA_WG, TransportKind.classify(awgProfile))
        assertEquals(TransportKind.VLESS_REALITY, TransportKind.classify(realityProfile))
        assertEquals(TransportKind.XHTTP_CDN, TransportKind.classify(xhttpProfile))
    }

    @Test
    fun `start connects to the first candidate then becomes healthy`() {
        val m = FailoverMachine(listOf(awg, reality, xhttp), killSwitch = true)
        val connecting = m.on(FailoverEvent.Start)
        assertTrue(connecting is FailoverState.Connecting)
        assertEquals(awg, (connecting as FailoverState.Connecting).candidate)
        val healthy = m.on(FailoverEvent.ConnectOk(40))
        assertTrue(healthy is FailoverState.Healthy)
        assertEquals(TransportKind.AMNEZIA_WG, (healthy as FailoverState.Healthy).candidate.kind)
    }

    @Test
    fun `dpi block hops amnezia to reality to xhttp`() {
        val m = FailoverMachine(listOf(awg, reality, xhttp), killSwitch = true)
        m.on(FailoverEvent.Start)
        m.on(FailoverEvent.ConnectOk())
        repeat(3) {
            m.on(FailoverEvent.Probe(ProbeResult(ok = false, dpiSuspected = true)))
        }
        val hop1 = m.state
        assertTrue(hop1 is FailoverState.FailingOver)
        hop1 as FailoverState.FailingOver
        assertEquals(TransportKind.AMNEZIA_WG, hop1.from?.kind)
        assertEquals(TransportKind.VLESS_REALITY, hop1.to.kind)
        assertEquals("dpi-block", hop1.reason)

        m.on(FailoverEvent.HopComplete)
        m.on(FailoverEvent.ConnectOk())
        repeat(3) {
            m.on(FailoverEvent.Probe(ProbeResult(ok = false, dpiSuspected = true)))
        }
        val hop2 = m.state as FailoverState.FailingOver
        assertEquals(TransportKind.XHTTP_CDN, hop2.to.kind)
    }

    @Test
    fun `kill switch holds tun when every transport is exhausted`() {
        val m = FailoverMachine(listOf(awg, reality), killSwitch = true)
        m.on(FailoverEvent.Start)
        m.on(FailoverEvent.ConnectFail(dpiSuspected = true))
        assertTrue(m.state is FailoverState.FailingOver)
        m.on(FailoverEvent.HopComplete)
        val held = m.on(FailoverEvent.ConnectFail(dpiSuspected = true))
        assertEquals(FailoverState.KillSwitchHeld, held)
    }

    @Test
    fun `without kill switch exhaustion is a hard failure`() {
        val m = FailoverMachine(listOf(awg), killSwitch = false)
        m.on(FailoverEvent.Start)
        val failed = m.on(FailoverEvent.ConnectFail())
        assertTrue(failed is FailoverState.Failed)
    }

    @Test
    fun `user stop returns to idle from healthy`() {
        val m = FailoverMachine(listOf(reality), killSwitch = true)
        m.on(FailoverEvent.Start)
        m.on(FailoverEvent.ConnectOk())
        assertEquals(FailoverState.Idle, m.on(FailoverEvent.UserStop))
    }

    @Test
    fun `degraded probes stay on the same transport until the threshold`() {
        val m = FailoverMachine(listOf(reality, xhttp), killSwitch = true)
        m.on(FailoverEvent.Start)
        m.on(FailoverEvent.ConnectOk())
        val degraded = m.on(FailoverEvent.Probe(ProbeResult(ok = false)))
        assertTrue(degraded is FailoverState.Degraded)
        assertEquals(reality, (degraded as FailoverState.Degraded).candidate)
    }

    @Test
    fun `split tunnel policy covers apps and domain suffixes`() {
        val policy = SplitTunnelPolicy(
            apps = setOf("com.bank"),
            excludeApps = true,
            bypassDomains = setOf("example.com"),
        )
        assertFalse(policy.shouldTunnelApp("com.bank", "app.ciphratun"))
        assertTrue(policy.shouldTunnelApp("com.browser", "app.ciphratun"))
        assertFalse(policy.shouldTunnelApp("app.ciphratun", "app.ciphratun"))
        assertTrue(policy.shouldBypassDomain("cdn.example.com"))
        assertTrue(policy.shouldBypassDomain("example.com"))
        assertFalse(policy.shouldBypassDomain("example.org"))
    }

    @Test
    fun `chain builder prefers the selected profile then default order`() {
        val profiles = listOf(
            Profile(id = 1, name = "a", protocol = Protocol.AMNEZIAWG, host = "h", port = 1, secret = "k"),
            Profile(
                id = 2, name = "r", protocol = Protocol.VLESS, host = "h", port = 443,
                secret = "u", security = "reality",
            ),
            Profile(
                id = 3, name = "x", protocol = Protocol.VLESS, host = "h", port = 443,
                secret = "u", network = "xhttp", security = "tls",
            ),
        )
        val chain = FailoverChain.build(profiles, preferredId = 3)
        assertEquals(3L, chain.first().profileId)
        assertEquals(3, chain.size)
    }
}
