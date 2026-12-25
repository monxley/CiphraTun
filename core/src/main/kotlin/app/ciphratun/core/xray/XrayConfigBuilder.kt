package app.ciphratun.core.xray

import app.ciphratun.core.json.Json
import app.ciphratun.core.json.JsonValue
import app.ciphratun.core.model.Profile
import app.ciphratun.core.model.Protocol

/**
 * Turns a [Profile] + [TunnelSettings] into a full Xray-core JSON config.
 *
 * The layout mirrors what V2Ray-family Android clients generate: one local
 * SOCKS inbound (fed by the TUN bridge), one proxy outbound built from the
 * profile, plus `direct`/`block` outbounds and routing rules for LAN
 * bypass, geoip bypass and ad blocking.
 */
object XrayConfigBuilder {

    fun build(profile: Profile, settings: TunnelSettings = TunnelSettings()): String =
        buildJson(profile, settings).encode()

    fun buildJson(profile: Profile, settings: TunnelSettings): JsonValue.Obj {
        val rules = mutableListOf<JsonValue>()
        if (settings.bypassLan) {
            rules += Json.obj(
                "type" to Json.str("field"),
                "outboundTag" to Json.str("direct"),
                "ip" to Json.arr(Json.str("geoip:private")),
            )
        }
        if (settings.bypassGeoipCountry.isNotBlank()) {
            rules += Json.obj(
                "type" to Json.str("field"),
                "outboundTag" to Json.str("direct"),
                "ip" to Json.arr(Json.str("geoip:${settings.bypassGeoipCountry.lowercase()}")),
            )
        }
        if (settings.blockAds) {
            rules += Json.obj(
                "type" to Json.str("field"),
                "outboundTag" to Json.str("block"),
                "domain" to Json.arr(Json.str("geosite:category-ads-all")),
            )
        }
        if (settings.bypassDomains.isNotEmpty()) {
            rules += Json.obj(
                "type" to Json.str("field"),
                "outboundTag" to Json.str("direct"),
                "domain" to Json.arr(settings.bypassDomains.map { Json.str("domain:$it") }),
            )
        }

        return Json.obj(
            "log" to Json.obj("loglevel" to Json.str(settings.logLevel)),
            "dns" to Json.obj(
                "servers" to Json.arr(Json.str(settings.dnsServer)),
            ),
            "inbounds" to Json.arr(
                Json.obj(
                    "tag" to Json.str("socks-in"),
                    "listen" to Json.str("127.0.0.1"),
                    "port" to Json.num(settings.socksPort),
                    "protocol" to Json.str("socks"),
                    "settings" to Json.obj(
                        "udp" to Json.bool(true),
                        "auth" to Json.str("noauth"),
                    ),
                    "sniffing" to if (settings.sniffing) Json.obj(
                        "enabled" to Json.bool(true),
                        "destOverride" to Json.arr(Json.str("http"), Json.str("tls")),
                        "routeOnly" to Json.bool(false),
                    ) else Json.obj("enabled" to Json.bool(false)),
                ),
            ),
            "outbounds" to Json.arr(
                buildProxyOutbound(profile, settings),
                Json.obj(
                    "tag" to Json.str("direct"),
                    "protocol" to Json.str("freedom"),
                ),
                Json.obj(
                    "tag" to Json.str("block"),
                    "protocol" to Json.str("blackhole"),
                ),
            ),
            "routing" to Json.obj(
                "domainStrategy" to Json.str("IPIfNonMatch"),
                "rules" to Json.arr(rules),
            ),
        )
    }

    fun buildProxyOutbound(profile: Profile, settings: TunnelSettings): JsonValue.Obj {
        val protocolSettings = when (profile.protocol) {
            Protocol.VLESS -> Json.obj(
                "vnext" to Json.arr(
                    Json.obj(
                        "address" to Json.str(profile.host),
                        "port" to Json.num(profile.port),
                        "users" to Json.arr(
                            Json.obj(
                                "id" to Json.str(profile.secret),
                                "encryption" to Json.str("none"),
                                "flow" to profile.flow?.let(Json::str),
                            ),
                        ),
                    ),
                ),
            )

            Protocol.VMESS -> Json.obj(
                "vnext" to Json.arr(
                    Json.obj(
                        "address" to Json.str(profile.host),
                        "port" to Json.num(profile.port),
                        "users" to Json.arr(
                            Json.obj(
                                "id" to Json.str(profile.secret),
                                "security" to Json.str(profile.vmessSecurity ?: "auto"),
                                "alterId" to Json.num(0),
                            ),
                        ),
                    ),
                ),
            )

            Protocol.TROJAN -> Json.obj(
                "servers" to Json.arr(
                    Json.obj(
                        "address" to Json.str(profile.host),
                        "port" to Json.num(profile.port),
                        "password" to Json.str(profile.secret),
                    ),
                ),
            )

            Protocol.SHADOWSOCKS -> Json.obj(
                "servers" to Json.arr(
                    Json.obj(
                        "address" to Json.str(profile.host),
                        "port" to Json.num(profile.port),
                        "method" to Json.str(profile.method ?: "aes-256-gcm"),
                        "password" to Json.str(profile.secret),
                    ),
                ),
            )

            Protocol.AMNEZIAWG -> throw IllegalArgumentException(
                "AmneziaWG is not an Xray outbound; start AmneziaEngine instead",
            )
        }

        val outbound = mutableListOf<Pair<String, JsonValue?>>(
            "tag" to Json.str("proxy"),
            "protocol" to Json.str(
                when (profile.protocol) {
                    Protocol.VLESS -> "vless"
                    Protocol.VMESS -> "vmess"
                    Protocol.TROJAN -> "trojan"
                    Protocol.SHADOWSOCKS -> "shadowsocks"
                    Protocol.AMNEZIAWG -> "amneziawg"
                },
            ),
            "settings" to protocolSettings,
            "streamSettings" to buildStreamSettings(profile),
        )
        if (settings.muxConcurrency > 0) {
            outbound += "mux" to Json.obj(
                "enabled" to Json.bool(true),
                "concurrency" to Json.num(settings.muxConcurrency),
            )
        }
        return Json.obj(*outbound.toTypedArray())
    }

    private fun buildStreamSettings(profile: Profile): JsonValue.Obj {
        val fields = mutableListOf<Pair<String, JsonValue?>>(
            "network" to Json.str(profile.network),
        )

        when (profile.security) {
            "tls" -> {
                fields += "security" to Json.str("tls")
                fields += "tlsSettings" to Json.obj(
                    "serverName" to Json.str(profile.sni ?: profile.hostHeader ?: profile.host),
                    "allowInsecure" to Json.bool(profile.allowInsecure),
                    "alpn" to profile.alpn
                        ?.split(',')
                        ?.map { Json.str(it.trim()) }
                        ?.let(Json::arr),
                    "fingerprint" to profile.fingerprint?.let(Json::str),
                )
            }

            "reality" -> {
                fields += "security" to Json.str("reality")
                fields += "realitySettings" to Json.obj(
                    "serverName" to Json.str(profile.sni ?: profile.host),
                    "publicKey" to Json.str(profile.publicKey ?: ""),
                    "shortId" to Json.str(profile.shortId ?: ""),
                    "spiderX" to Json.str(profile.spiderX ?: ""),
                    "fingerprint" to Json.str(profile.fingerprint ?: "chrome"),
                )
            }
        }

        when (profile.network) {
            "ws" -> fields += "wsSettings" to Json.obj(
                "path" to Json.str(profile.path ?: "/"),
                "host" to (profile.hostHeader ?: profile.sni)?.let(Json::str),
            )

            "grpc" -> fields += "grpcSettings" to Json.obj(
                "serviceName" to Json.str(profile.serviceName ?: profile.path ?: ""),
            )

            "httpupgrade" -> fields += "httpupgradeSettings" to Json.obj(
                "path" to Json.str(profile.path ?: "/"),
                "host" to (profile.hostHeader ?: profile.sni)?.let(Json::str),
            )

            "xhttp" -> fields += "xhttpSettings" to Json.obj(
                "path" to Json.str(profile.path ?: "/"),
                "host" to (profile.hostHeader ?: profile.sni)?.let(Json::str),
            )
        }

        return Json.obj(*fields.toTypedArray())
    }
}
