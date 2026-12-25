package app.ciphratun.core.failover

/**
 * Per-app and per-domain split-tunnel policy. Apps map onto
 * VpnService include/exclude lists; domains become Xray routing rules
 * that send matching destinations `direct`.
 */
data class SplitTunnelPolicy(
    val apps: Set<String> = emptySet(),
    /** true = [apps] bypass the VPN; false = only [apps] use the VPN. */
    val excludeApps: Boolean = true,
    val bypassDomains: Set<String> = emptySet(),
) {
    fun shouldTunnelApp(packageName: String, selfPackage: String): Boolean {
        if (packageName == selfPackage) return false
        if (apps.isEmpty()) return true
        val listed = packageName in apps
        return if (excludeApps) !listed else listed
    }

    fun shouldBypassDomain(host: String): Boolean {
        val needle = host.lowercase().trimEnd('.')
        return bypassDomains.any { raw ->
            val domain = raw.lowercase().trim().trimEnd('.')
            domain.isNotEmpty() && (needle == domain || needle.endsWith(".$domain"))
        }
    }
}
