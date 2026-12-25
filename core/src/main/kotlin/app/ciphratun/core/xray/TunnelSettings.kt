package app.ciphratun.core.xray

/**
 * User-tunable options that shape the generated Xray config and the TUN
 * session. Persisted (sealed) in Ciphra's `settings` table.
 */
data class TunnelSettings(
    /** Local SOCKS inbound the TUN device is bridged into. */
    val socksPort: Int = 10808,
    /** Route private/LAN destinations outside the tunnel. */
    val bypassLan: Boolean = true,
    /** Keep domestic traffic direct via geoip (e.g. "ru", "ir", "cn"); empty = off. */
    val bypassGeoipCountry: String = "",
    /** Block ads via geosite category-ads-all (needs geosite.dat). */
    val blockAds: Boolean = false,
    /** DNS server pushed to the TUN session and used by Xray. */
    val dnsServer: String = "1.1.1.1",
    /** Per-app VPN: package names, comma-joined when persisted. */
    val splitTunnelApps: Set<String> = emptySet(),
    /** true = splitTunnelApps are EXCLUDED from the VPN, false = only they use it. */
    val splitTunnelExclude: Boolean = true,
    /** Refuse all traffic when the tunnel is down (VpnService blocking mode). */
    val killSwitch: Boolean = false,
    /** Xray log level: none | error | warning | info | debug. */
    val logLevel: String = "warning",
    /** Enable traffic sniffing for routing by domain. */
    val sniffing: Boolean = true,
    /** Xray Mux concurrency, 0 = disabled. */
    val muxConcurrency: Int = 0,
    /** Morphing profile id: off | quic-chrome | https-chrome. */
    val morphProfileId: String = "quic-chrome",
    /** Live failover across AmneziaWG ↔ VLESS-Reality ↔ xHTTP. */
    val autoFailover: Boolean = true,
    /** Domain suffixes routed outside the tunnel (split tunneling). */
    val bypassDomains: Set<String> = emptySet(),
)
