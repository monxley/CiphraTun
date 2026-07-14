package app.ciphratun.vpn

import android.os.ParcelFileDescriptor

/**
 * Bridges the VpnService TUN device into the local SOCKS inbound that the
 * Xray config exposes.
 *
 * The conventional implementation is hev-socks5-tunnel or badvpn
 * tun2socks compiled as libtun2socks.so; some libXray builds ship the
 * bridge themselves. Like [XrayEngine] this is a seam: the app runs
 * without the native artifact, connecting requires it.
 */
interface TunBridge {
    val isAvailable: Boolean
    fun start(tun: ParcelFileDescriptor, mtu: Int, socksPort: Int)
    fun stop()
}

/**
 * Reflective binding to hev-socks5-tunnel's Android bindings
 * (`hev.htproxy.TProxyService` naming varies by packaging — this targets
 * the common `TProxyStartService`/`TProxyStopService` JNI surface exposed
 * through a `SocksTun` helper class if bundled).
 */
class HevTunBridge : TunBridge {

    private val cls: Class<*>? = try {
        Class.forName("hev.sockstun.TProxy")
    } catch (_: ClassNotFoundException) {
        null
    }

    override val isAvailable: Boolean get() = cls != null

    override fun start(tun: ParcelFileDescriptor, mtu: Int, socksPort: Int) {
        val c = cls ?: throw IllegalStateException(
            "TUN bridge not bundled: add hev-socks5-tunnel (libhev-socks5-tunnel.so + bindings) " +
                "or a libXray build with a built-in tun bridge",
        )
        val start = c.getMethod(
            "start",
            Int::class.javaPrimitiveType, // tun fd
            Int::class.javaPrimitiveType, // mtu
            String::class.java,           // socks host
            Int::class.javaPrimitiveType, // socks port
        )
        start.invoke(null, tun.fd, mtu, "127.0.0.1", socksPort)
    }

    override fun stop() {
        val c = cls ?: return
        c.getMethod("stop").invoke(null)
    }
}
