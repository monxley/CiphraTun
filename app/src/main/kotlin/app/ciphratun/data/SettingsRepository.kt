package app.ciphratun.data

import app.ciphratun.ciphra.CiphraException
import app.ciphratun.core.sql.Sql
import app.ciphratun.core.xray.TunnelSettings

class SettingsRepository(private val database: AppDatabase) {
    private val db get() = database.db

    fun get(key: String): String? =
        db.query("SELECT val FROM settings WHERE skey = ${Sql.str(key)}")
            .firstOrNull()?.text("val")

    fun set(key: String, value: String) {
        val updated = db.execute(
            "UPDATE settings SET val = ${Sql.str(value)} WHERE skey = ${Sql.str(key)}",
        ).firstOrNull()?.count ?: 0
        if (updated == 0L) {
            try {
                db.execute("INSERT INTO settings VALUES (${Sql.str(key)}, ${Sql.str(value)})")
            } catch (e: CiphraException) {
                // Lost a rare race with another writer; the row exists now.
                if (e.message?.contains("duplicate") != true) throw e
                db.execute("UPDATE settings SET val = ${Sql.str(value)} WHERE skey = ${Sql.str(key)}")
            }
        }
    }

    var selectedProfileId: Long
        get() = get(KEY_SELECTED_PROFILE)?.toLongOrNull() ?: 0L
        set(value) = set(KEY_SELECTED_PROFILE, value.toString())

    fun loadTunnelSettings(): TunnelSettings = TunnelSettings(
        socksPort = get("socks_port")?.toIntOrNull() ?: 10808,
        bypassLan = get("bypass_lan")?.toBooleanStrictOrNull() ?: true,
        bypassGeoipCountry = get("bypass_geoip") ?: "",
        blockAds = get("block_ads")?.toBooleanStrictOrNull() ?: false,
        dnsServer = get("dns_server") ?: "1.1.1.1",
        splitTunnelApps = get("split_apps")?.split(',')?.filter { it.isNotBlank() }?.toSet() ?: emptySet(),
        splitTunnelExclude = get("split_exclude")?.toBooleanStrictOrNull() ?: true,
        killSwitch = get("kill_switch")?.toBooleanStrictOrNull() ?: false,
        logLevel = get("log_level") ?: "warning",
        sniffing = get("sniffing")?.toBooleanStrictOrNull() ?: true,
        muxConcurrency = get("mux_concurrency")?.toIntOrNull() ?: 0,
        morphProfileId = get("morph_profile") ?: "quic-chrome",
        autoFailover = get("auto_failover")?.toBooleanStrictOrNull() ?: true,
        bypassDomains = get("bypass_domains")?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }?.toSet()
            ?: emptySet(),
    )

    fun saveTunnelSettings(s: TunnelSettings) {
        set("socks_port", s.socksPort.toString())
        set("bypass_lan", s.bypassLan.toString())
        set("bypass_geoip", s.bypassGeoipCountry)
        set("block_ads", s.blockAds.toString())
        set("dns_server", s.dnsServer)
        set("split_apps", s.splitTunnelApps.joinToString(","))
        set("split_exclude", s.splitTunnelExclude.toString())
        set("kill_switch", s.killSwitch.toString())
        set("log_level", s.logLevel)
        set("sniffing", s.sniffing.toString())
        set("mux_concurrency", s.muxConcurrency.toString())
        set("morph_profile", s.morphProfileId)
        set("auto_failover", s.autoFailover.toString())
        set("bypass_domains", s.bypassDomains.joinToString(","))
    }

    companion object {
        private const val KEY_SELECTED_PROFILE = "selected_profile_id"
    }
}
