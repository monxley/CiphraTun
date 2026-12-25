package app.ciphratun.core.failover

import app.ciphratun.core.model.Profile
import app.ciphratun.core.model.Protocol

/**
 * The three transports the live failover machine can rotate through.
 * Classification is derived from the sealed profile so the UI does not
 * need a second source of truth.
 */
enum class TransportKind(val id: String) {
    AMNEZIA_WG("amneziawg"),
    VLESS_REALITY("vless-reality"),
    XHTTP_CDN("xhttp-cdn");

    companion object {
        fun classify(profile: Profile): TransportKind? = when {
            profile.protocol == Protocol.AMNEZIAWG -> AMNEZIA_WG
            profile.protocol == Protocol.VLESS && profile.security == "reality" -> VLESS_REALITY
            profile.network == "xhttp" -> XHTTP_CDN
            else -> null
        }

        fun fromId(id: String): TransportKind? = entries.firstOrNull { it.id == id }
    }
}

/** One candidate in the failover chain, already classified. */
data class TransportCandidate(
    val profileId: Long,
    val kind: TransportKind,
    val host: String,
    val port: Int,
    val name: String,
) {
    companion object {
        fun from(profile: Profile): TransportCandidate? {
            val kind = TransportKind.classify(profile) ?: return null
            return TransportCandidate(profile.id, kind, profile.host, profile.port, profile.name)
        }
    }
}
