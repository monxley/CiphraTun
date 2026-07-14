package app.ciphratun.net

import app.ciphratun.core.model.Profile
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Measures TCP handshake time to a profile's server — the same "real
 * delay to the door" metric other clients call tcping. Runs off the main
 * thread (callers use Dispatchers.IO).
 */
object PingTester {

    fun tcpPingMs(profile: Profile, timeoutMs: Int = 3000): Long =
        try {
            val start = System.nanoTime()
            Socket().use { socket ->
                socket.connect(InetSocketAddress(profile.host, profile.port), timeoutMs)
            }
            (System.nanoTime() - start) / 1_000_000
        } catch (_: Exception) {
            -1L
        }
}
