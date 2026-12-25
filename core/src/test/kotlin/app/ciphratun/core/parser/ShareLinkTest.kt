package app.ciphratun.core.parser

import app.ciphratun.core.model.Protocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64

class ShareLinkTest {

    @Test
    fun `parses vless reality link`() {
        val p = ShareLink.parse(
            "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443" +
                "?type=tcp&security=reality&sni=www.microsoft.com&fp=chrome" +
                "&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=6ba85179&flow=xtls-rprx-vision" +
                "#%D0%9C%D0%BE%D0%B9%20%D1%81%D0%B5%D1%80%D0%B2%D0%B5%D1%80"
        )
        assertEquals(Protocol.VLESS, p.protocol)
        assertEquals("1.2.3.4", p.host)
        assertEquals(443, p.port)
        assertEquals("b831381d-6324-4d53-ad4f-8cda48b30811", p.secret)
        assertEquals("reality", p.security)
        assertEquals("www.microsoft.com", p.sni)
        assertEquals("chrome", p.fingerprint)
        assertEquals("SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc", p.publicKey)
        assertEquals("6ba85179", p.shortId)
        assertEquals("xtls-rprx-vision", p.flow)
        assertEquals("Мой сервер", p.name)
    }

    @Test
    fun `parses vless ws tls link`() {
        val p = ShareLink.parse(
            "vless://uuid-here@example.com:443?type=ws&security=tls&path=%2Fws&host=cdn.example.com#ws"
        )
        assertEquals("ws", p.network)
        assertEquals("/ws", p.path)
        assertEquals("cdn.example.com", p.hostHeader)
    }

    @Test
    fun `parses vmess base64 json link`() {
        val json = """{"v":"2","ps":"tokyo","add":"jp.example.com","port":"8443","id":"a3482e88-686a-4a58-8126-99c9df64b7bf","aid":"0","scy":"auto","net":"ws","host":"jp.example.com","path":"/vm","tls":"tls","sni":"jp.example.com"}"""
        val link = "vmess://" + Base64.getEncoder().encodeToString(json.toByteArray(StandardCharsets.UTF_8))
        val p = ShareLink.parse(link)
        assertEquals(Protocol.VMESS, p.protocol)
        assertEquals("tokyo", p.name)
        assertEquals("jp.example.com", p.host)
        assertEquals(8443, p.port)
        assertEquals("a3482e88-686a-4a58-8126-99c9df64b7bf", p.secret)
        assertEquals("ws", p.network)
        assertEquals("/vm", p.path)
        assertEquals("tls", p.security)
    }

    @Test
    fun `parses trojan link with default tls`() {
        val p = ShareLink.parse("trojan://p%40ssw0rd@srv.example.com:443?sni=srv.example.com#tj")
        assertEquals(Protocol.TROJAN, p.protocol)
        assertEquals("p@ssw0rd", p.secret)
        assertEquals("tls", p.security)
    }

    @Test
    fun `parses sip002 shadowsocks link`() {
        val userinfo = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("aes-256-gcm:secret-pass".toByteArray(StandardCharsets.UTF_8))
        val p = ShareLink.parse("ss://$userinfo@5.6.7.8:8388#home")
        assertEquals(Protocol.SHADOWSOCKS, p.protocol)
        assertEquals("aes-256-gcm", p.method)
        assertEquals("secret-pass", p.secret)
        assertEquals("5.6.7.8", p.host)
        assertEquals(8388, p.port)
    }

    @Test
    fun `parses legacy shadowsocks link`() {
        val body = Base64.getEncoder()
            .encodeToString("chacha20-ietf-poly1305:pw@9.9.9.9:1234".toByteArray(StandardCharsets.UTF_8))
        val p = ShareLink.parse("ss://$body#legacy")
        assertEquals("chacha20-ietf-poly1305", p.method)
        assertEquals("pw", p.secret)
        assertEquals("9.9.9.9", p.host)
        assertEquals(1234, p.port)
    }

    @Test
    fun `parses ipv6 host`() {
        val p = ShareLink.parse("vless://uuid@[2001:db8::1]:443?type=tcp#v6")
        assertEquals("2001:db8::1", p.host)
        assertEquals(443, p.port)
    }

    @Test
    fun `vless round-trip preserves fields`() {
        val original = ShareLink.parse(
            "vless://u-u-i-d@h.example.org:8443?type=grpc&security=tls&sni=h.example.org" +
                "&serviceName=svc&fp=firefox&alpn=h2#grpc%20node"
        )
        val reparsed = ShareLink.parse(ShareLink.format(original))
        assertEquals(original, reparsed)
    }

    @Test
    fun `vmess round-trip preserves fields`() {
        val json = """{"v":"2","ps":"rt","add":"x.example.com","port":443,"id":"iiii","net":"tcp","tls":"tls"}"""
        val link = "vmess://" + Base64.getEncoder().encodeToString(json.toByteArray(StandardCharsets.UTF_8))
        val original = ShareLink.parse(link)
        val reparsed = ShareLink.parse(ShareLink.format(original))
        assertEquals(original.copy(name = reparsed.name), reparsed)
    }

    @Test
    fun `shadowsocks round-trip preserves fields`() {
        val userinfo = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("aes-128-gcm:pw123".toByteArray(StandardCharsets.UTF_8))
        val original = ShareLink.parse("ss://$userinfo@ss.example.com:443#node")
        val reparsed = ShareLink.parse(ShareLink.format(original))
        assertEquals(original, reparsed)
    }

    @Test
    fun `parses amneziawg link`() {
        val p = ShareLink.parse(
            "awg://privkey@wg.example:51820?publickey=peerpub&psk=abc&jc=4&jmin=40&jmax=70#edge",
        )
        assertEquals(Protocol.AMNEZIAWG, p.protocol)
        assertEquals("privkey", p.secret)
        assertEquals("wg.example", p.host)
        assertEquals(51820, p.port)
        assertEquals("peerpub", p.publicKey)
        assertEquals("abc", p.shortId)
        assertEquals("edge", p.name)
        val reparsed = ShareLink.parse(ShareLink.format(p))
        assertEquals(p.secret, reparsed.secret)
        assertEquals(p.publicKey, reparsed.publicKey)
    }

    @Test(expected = ShareLink.ParseException::class)
    fun `rejects unknown scheme`() {
        ShareLink.parse("wireguard://something")
    }

    @Test(expected = ShareLink.ParseException::class)
    fun `rejects missing port`() {
        ShareLink.parse("vless://uuid@hostonly?type=tcp#x")
    }

    @Test
    fun `default name falls back to host-port`() {
        val p = ShareLink.parse("trojan://pw@a.b.c:443")
        assertEquals("a.b.c:443", p.name)
        assertFalse(p.allowInsecure)
        assertTrue(p.latencyMs < 0)
    }
}
