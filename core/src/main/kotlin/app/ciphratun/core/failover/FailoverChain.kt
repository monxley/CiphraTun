package app.ciphratun.core.failover

import app.ciphratun.core.model.Profile

/**
 * Builds the default hop order AmneziaWG → VLESS-Reality → xHTTP/CDN
 * from the sealed profile list. Profiles that do not classify as one of
 * the three transports are skipped. If [preferredId] classifies, it is
 * rotated to the front so a user-selected server is tried first.
 */
object FailoverChain {

    val DEFAULT_ORDER: List<TransportKind> = listOf(
        TransportKind.AMNEZIA_WG,
        TransportKind.VLESS_REALITY,
        TransportKind.XHTTP_CDN,
    )

    fun build(profiles: List<Profile>, preferredId: Long = 0): List<TransportCandidate> {
        val classified = profiles.mapNotNull { TransportCandidate.from(it) }
        val byKind = DEFAULT_ORDER.mapNotNull { kind -> classified.firstOrNull { it.kind == kind } }
        if (preferredId == 0L) return byKind
        val preferred = classified.firstOrNull { it.profileId == preferredId } ?: return byKind
        return listOf(preferred) + byKind.filter { it.profileId != preferred.profileId }
    }
}
