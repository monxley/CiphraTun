package app.ciphratun.vpn

import app.ciphratun.core.failover.ProbeResult
import app.ciphratun.core.model.Profile
import app.ciphratun.net.PingTester
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Live health probe used by the failover loop. TCP handshake failures
 * and timeouts are treated as DPI-suspected when they repeat; a
 * successful handshake with extreme latency is degradation, not a hop
 * by itself (the machine waits for the consecutive-fail threshold).
 */
object HealthProbe {

    fun probe(profile: Profile, timeoutMs: Int = 3000): ProbeResult {
        val latency = PingTester.tcpPingMs(profile, timeoutMs)
        if (latency >= 0) {
            return ProbeResult(ok = true, latencyMs = latency, dpiSuspected = false, detail = "tcp $latency ms")
        }
        val reset = sawReset(profile, timeoutMs)
        return ProbeResult(
            ok = false,
            latencyMs = -1,
            dpiSuspected = true,
            detail = if (reset) "connection reset" else "timeout",
        )
    }

    private fun sawReset(profile: Profile, timeoutMs: Int): Boolean =
        try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(profile.host, profile.port), timeoutMs)
            }
            false
        } catch (e: Exception) {
            val msg = e.message?.lowercase().orEmpty()
            msg.contains("reset") || msg.contains("refused") || msg.contains("unreachable")
        }
}
