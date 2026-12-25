package app.ciphratun.vpn

import app.ciphratun.core.model.Profile
import java.io.File

/**
 * Seam to an AmneziaWG userspace engine (wireguard-android / amneziawg-go).
 * Like [XrayEngine], the native artifact is built from source and bound
 * reflectively so the app still assembles without it.
 */
interface AmneziaEngine {
    val isAvailable: Boolean
    val isRunning: Boolean
    fun start(profile: Profile, workDir: File)
    fun stop()
}

class ReflectiveAmneziaEngine : AmneziaEngine {

    private val cls: Class<*>? = try {
        Class.forName("org.amnezia.awg.GoBackend")
    } catch (_: ClassNotFoundException) {
        try {
            Class.forName("com.wireguard.android.backend.GoBackend")
        } catch (_: ClassNotFoundException) {
            null
        }
    }

    override val isAvailable: Boolean get() = cls != null

    @Volatile
    override var isRunning: Boolean = false
        private set

    override fun start(profile: Profile, workDir: File) {
        val c = cls ?: throw IllegalStateException(
            "AmneziaWG engine not bundled: add amneziawg-android / wireguard-go " +
                "and rebuild. Failover will hop to VLESS-Reality / xHTTP.",
        )
        workDir.mkdirs()
        val conf = File(workDir, "awg.conf")
        conf.writeText(renderConfig(profile))
        val start = c.methods.firstOrNull {
            it.name.equals("awgStart", ignoreCase = true) ||
                it.name.equals("start", ignoreCase = true)
        } ?: throw IllegalStateException(
            "AmneziaWG backend present but has no start/awgStart entry; " +
                "failover will hop to the next transport",
        )
        when (start.parameterCount) {
            0 -> start.invoke(null)
            1 -> start.invoke(null, conf.absolutePath)
            else -> throw IllegalStateException("unsupported AmneziaWG start signature")
        }
        isRunning = true
    }

    override fun stop() {
        val c = cls ?: return
        runCatching {
            c.methods.firstOrNull { it.name.contains("stop", ignoreCase = true) }
                ?.invoke(null, *arrayOfNulls(0))
        }
        isRunning = false
    }

    companion object {
        fun renderConfig(profile: Profile): String = buildString {
            appendLine("[Interface]")
            appendLine("PrivateKey = ${profile.secret}")
            profile.path?.split(',')?.forEach { kv ->
                val eq = kv.indexOf('=')
                if (eq > 0) {
                    val key = kv.substring(0, eq)
                    val mapped = when (key) {
                        "jc" -> "Jc"
                        "jmin" -> "Jmin"
                        "jmax" -> "Jmax"
                        "s1" -> "S1"
                        "s2" -> "S2"
                        "h1" -> "H1"
                        "h2" -> "H2"
                        "h3" -> "H3"
                        "h4" -> "H4"
                        else -> key
                    }
                    appendLine("$mapped = ${kv.substring(eq + 1)}")
                }
            }
            appendLine()
            appendLine("[Peer]")
            appendLine("PublicKey = ${profile.publicKey ?: ""}")
            profile.shortId?.let { appendLine("PresharedKey = $it") }
            appendLine("Endpoint = ${profile.host}:${profile.port}")
            appendLine("AllowedIPs = 0.0.0.0/0, ::/0")
        }
    }
}
