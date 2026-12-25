package app.ciphratun.core.xray

import app.ciphratun.core.json.Json
import app.ciphratun.core.json.JsonValue
import app.ciphratun.core.model.Profile
import app.ciphratun.core.model.Protocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class XrayConfigBuilderTest {

    private val realityProfile = Profile(
        name = "reality",
        protocol = Protocol.VLESS,
        host = "1.2.3.4",
        port = 443,
        secret = "uuid-x",
        network = "tcp",
        security = "reality",
        sni = "www.microsoft.com",
        publicKey = "pbk-x",
        shortId = "sid-x",
        fingerprint = "chrome",
        flow = "xtls-rprx-vision",
    )

    private fun parse(profile: Profile, settings: TunnelSettings = TunnelSettings()): JsonValue.Obj =
        Json.parse(XrayConfigBuilder.build(profile, settings)) as JsonValue.Obj

    @Test
    fun `emits socks inbound on configured port`() {
        val cfg = parse(realityProfile, TunnelSettings(socksPort = 12345))
        val inbound = cfg.arr("inbounds")!!.items[0] as JsonValue.Obj
        assertEquals(12345, inbound.int("port"))
        assertEquals("socks", inbound.str("protocol"))
    }

    @Test
    fun `vless reality outbound carries reality settings and flow`() {
        val cfg = parse(realityProfile)
        val outbound = cfg.arr("outbounds")!!.items[0] as JsonValue.Obj
        assertEquals("vless", outbound.str("protocol"))

        val user = outbound.obj("settings")!!.arr("vnext")!!.items[0]
            .let { it as JsonValue.Obj }.arr("users")!!.items[0] as JsonValue.Obj
        assertEquals("uuid-x", user.str("id"))
        assertEquals("xtls-rprx-vision", user.str("flow"))

        val stream = outbound.obj("streamSettings")!!
        assertEquals("reality", stream.str("security"))
        val reality = stream.obj("realitySettings")!!
        assertEquals("www.microsoft.com", reality.str("serverName"))
        assertEquals("pbk-x", reality.str("publicKey"))
        assertEquals("sid-x", reality.str("shortId"))
    }

    @Test
    fun `trojan ws tls outbound carries ws and tls settings`() {
        val p = Profile(
            name = "t", protocol = Protocol.TROJAN, host = "h.example.com", port = 443,
            secret = "pw", network = "ws", security = "tls", path = "/tj", sni = "h.example.com",
        )
        val outbound = parse(p).arr("outbounds")!!.items[0] as JsonValue.Obj
        assertEquals("trojan", outbound.str("protocol"))
        val server = outbound.obj("settings")!!.arr("servers")!!.items[0] as JsonValue.Obj
        assertEquals("pw", server.str("password"))
        val stream = outbound.obj("streamSettings")!!
        assertEquals("/tj", stream.obj("wsSettings")!!.str("path"))
        assertEquals("h.example.com", stream.obj("tlsSettings")!!.str("serverName"))
    }

    @Test
    fun `shadowsocks outbound carries method`() {
        val p = Profile(
            name = "s", protocol = Protocol.SHADOWSOCKS, host = "9.9.9.9", port = 8388,
            secret = "pw", method = "chacha20-ietf-poly1305",
        )
        val outbound = parse(p).arr("outbounds")!!.items[0] as JsonValue.Obj
        val server = outbound.obj("settings")!!.arr("servers")!!.items[0] as JsonValue.Obj
        assertEquals("chacha20-ietf-poly1305", server.str("method"))
    }

    @Test
    fun `lan bypass and ad block become routing rules`() {
        val cfg = parse(realityProfile, TunnelSettings(bypassLan = true, blockAds = true))
        val rules = cfg.obj("routing")!!.arr("rules")!!.items.map { it as JsonValue.Obj }
        assertTrue(rules.any { it.str("outboundTag") == "direct" })
        assertTrue(rules.any { it.str("outboundTag") == "block" })
    }

    @Test
    fun `no rules when everything is off`() {
        val cfg = parse(realityProfile, TunnelSettings(bypassLan = false, blockAds = false))
        assertEquals(0, cfg.obj("routing")!!.arr("rules")!!.items.size)
    }

    @Test
    fun `bypass domains become direct routing rules`() {
        val cfg = parse(
            realityProfile,
            TunnelSettings(bypassLan = false, bypassDomains = setOf("example.com")),
        )
        val rules = cfg.obj("routing")!!.arr("rules")!!.items.map { it as JsonValue.Obj }
        assertTrue(rules.any { rule ->
            rule.str("outboundTag") == "direct" &&
                rule.arr("domain")!!.items.any { (it as JsonValue.Str).value == "domain:example.com" }
        })
    }

    @Test
    fun `mux disabled by default enabled when set`() {
        val without = parse(realityProfile).arr("outbounds")!!.items[0] as JsonValue.Obj
        assertNull(without.obj("mux"))
        val with = parse(realityProfile, TunnelSettings(muxConcurrency = 8))
            .arr("outbounds")!!.items[0] as JsonValue.Obj
        assertNotNull(with.obj("mux"))
        assertEquals(8, with.obj("mux")!!.int("concurrency"))
    }
}
