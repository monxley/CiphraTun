package app.ciphratun.core.parser

import app.ciphratun.core.json.Json
import app.ciphratun.core.json.JsonValue
import app.ciphratun.core.model.Profile
import app.ciphratun.core.model.Protocol
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Parses and formats the share-link URI formats the V2Ray ecosystem uses:
 *
 *   vless://uuid@host:port?type=ws&security=reality&pbk=...#name
 *   vmess://base64({"v":"2","ps":"name","add":"host",...})
 *   trojan://password@host:port?sni=...#name
 *   ss://base64(method:password)@host:port#name   (SIP002)
 *   ss://base64(method:password@host:port)#name   (legacy)
 */
object ShareLink {

    class ParseException(message: String, cause: Throwable? = null) : Exception(message, cause)

    fun parse(uri: String): Profile {
        val trimmed = uri.trim()
        val scheme = trimmed.substringBefore("://", "")
        return when (Protocol.fromScheme(scheme)) {
            Protocol.VLESS -> parseUserInfoUri(trimmed, Protocol.VLESS)
            Protocol.TROJAN -> parseUserInfoUri(trimmed, Protocol.TROJAN)
            Protocol.VMESS -> parseVmess(trimmed)
            Protocol.SHADOWSOCKS -> parseShadowsocks(trimmed)
            Protocol.AMNEZIAWG -> parseAmnezia(trimmed)
            null -> when (scheme.lowercase()) {
                "amneziawg", "amnezia" -> parseAmnezia(trimmed)
                else -> throw ParseException("unsupported link scheme: '$scheme'")
            }
        }
    }

    /** vless:// and trojan:// share the userinfo@host:port?query#name shape. */
    private fun parseUserInfoUri(uri: String, protocol: Protocol): Profile {
        val rest = uri.substringAfter("://")
        val fragment = rest.substringAfter('#', "").let(::urlDecode)
        val beforeFragment = rest.substringBefore('#')
        val query = beforeFragment.substringAfter('?', "")
        val authority = beforeFragment.substringBefore('?')

        val at = authority.lastIndexOf('@')
        if (at <= 0) throw ParseException("missing userinfo in ${protocol.scheme} link")
        val secret = urlDecode(authority.substring(0, at))
        val (host, port) = splitHostPort(authority.substring(at + 1))

        val params = parseQuery(query)
        val network = params["type"] ?: "tcp"
        val security = params["security"] ?: if (protocol == Protocol.TROJAN) "tls" else "none"

        return Profile(
            name = fragment.ifBlank { "$host:$port" },
            protocol = protocol,
            host = host,
            port = port,
            secret = secret,
            network = network,
            security = security,
            sni = params["sni"] ?: params["peer"],
            alpn = params["alpn"],
            fingerprint = params["fp"],
            publicKey = params["pbk"],
            shortId = params["sid"],
            spiderX = params["spx"],
            path = params["path"],
            hostHeader = params["host"],
            serviceName = params["serviceName"],
            flow = params["flow"],
            allowInsecure = params["allowInsecure"] == "1" || params["allowInsecure"] == "true",
        )
    }

    private fun parseVmess(uri: String): Profile {
        val payload = uri.substringAfter("://").substringBefore('#')
        val json = try {
            Json.parse(String(decodeBase64(payload), StandardCharsets.UTF_8))
        } catch (e: Exception) {
            throw ParseException("vmess link payload is not base64 JSON", e)
        }
        val obj = json as? JsonValue.Obj ?: throw ParseException("vmess payload is not an object")

        val host = obj.str("add") ?: throw ParseException("vmess payload missing 'add'")
        val port = obj.int("port") ?: throw ParseException("vmess payload missing 'port'")
        val id = obj.str("id") ?: throw ParseException("vmess payload missing 'id'")
        val tls = obj.str("tls")

        return Profile(
            name = obj.str("ps")?.ifBlank { null } ?: "$host:$port",
            protocol = Protocol.VMESS,
            host = host,
            port = port,
            secret = id,
            network = obj.str("net")?.ifBlank { null } ?: "tcp",
            security = if (tls == "tls" || tls == "reality") tls else "none",
            sni = obj.str("sni")?.ifBlank { null },
            alpn = obj.str("alpn")?.ifBlank { null },
            fingerprint = obj.str("fp")?.ifBlank { null },
            path = obj.str("path")?.ifBlank { null },
            hostHeader = obj.str("host")?.ifBlank { null },
            serviceName = obj.str("path")?.takeIf { obj.str("net") == "grpc" },
            vmessSecurity = obj.str("scy")?.ifBlank { null },
        )
    }

    private fun parseShadowsocks(uri: String): Profile {
        val rest = uri.substringAfter("://")
        val fragment = rest.substringAfter('#', "").let(::urlDecode)
        val body = rest.substringBefore('#').substringBefore('?')

        val at = body.lastIndexOf('@')
        val (methodAndPassword, hostPort) = if (at > 0) {
            // SIP002: base64url(method:password)@host:port — userinfo may also
            // be plain "method:password" percent-encoded.
            val userinfo = body.substring(0, at)
            val decoded = try {
                String(decodeBase64(userinfo), StandardCharsets.UTF_8)
            } catch (_: Exception) {
                urlDecode(userinfo)
            }
            decoded to body.substring(at + 1)
        } else {
            // Legacy: the whole body is base64(method:password@host:port).
            val decoded = try {
                String(decodeBase64(body), StandardCharsets.UTF_8)
            } catch (e: Exception) {
                throw ParseException("ss link is neither SIP002 nor legacy base64", e)
            }
            val innerAt = decoded.lastIndexOf('@')
            if (innerAt <= 0) throw ParseException("legacy ss link missing '@'")
            decoded.substring(0, innerAt) to decoded.substring(innerAt + 1)
        }

        val colon = methodAndPassword.indexOf(':')
        if (colon <= 0) throw ParseException("ss link missing 'method:password'")
        val method = methodAndPassword.substring(0, colon)
        val password = methodAndPassword.substring(colon + 1)
        val (host, port) = splitHostPort(hostPort)

        return Profile(
            name = fragment.ifBlank { "$host:$port" },
            protocol = Protocol.SHADOWSOCKS,
            host = host,
            port = port,
            secret = password,
            method = method,
        )
    }

    /**
     * awg://privatekey@host:port?publickey=...&psk=...&jc=4&jmin=40&jmax=70#name
     * Also accepts amneziawg:// and amnezia://.
     */
    private fun parseAmnezia(uri: String): Profile {
        val rest = uri.substringAfter("://")
        val fragment = rest.substringAfter('#', "").let(::urlDecode)
        val beforeFragment = rest.substringBefore('#')
        val query = beforeFragment.substringAfter('?', "")
        val authority = beforeFragment.substringBefore('?')
        val at = authority.lastIndexOf('@')
        if (at <= 0) throw ParseException("missing private key in awg link")
        val secret = urlDecode(authority.substring(0, at))
        val (host, port) = splitHostPort(authority.substring(at + 1))
        val params = parseQuery(query)
        val junk = listOfNotNull(
            params["jc"]?.let { "jc=$it" },
            params["jmin"]?.let { "jmin=$it" },
            params["jmax"]?.let { "jmax=$it" },
            params["s1"]?.let { "s1=$it" },
            params["s2"]?.let { "s2=$it" },
            params["h1"]?.let { "h1=$it" },
            params["h2"]?.let { "h2=$it" },
            params["h3"]?.let { "h3=$it" },
            params["h4"]?.let { "h4=$it" },
        ).joinToString(",")
        return Profile(
            name = fragment.ifBlank { "$host:$port" },
            protocol = Protocol.AMNEZIAWG,
            host = host,
            port = port,
            secret = secret,
            network = "udp",
            security = "awg",
            publicKey = params["publickey"] ?: params["pk"] ?: params["pbk"],
            shortId = params["psk"] ?: params["presharedkey"],
            path = junk.ifBlank { null },
            sni = params["sni"],
        )
    }

    /** Formats a profile back into a shareable URI. */
    fun format(p: Profile): String = when (p.protocol) {
        Protocol.VLESS, Protocol.TROJAN -> buildString {
            append(p.protocol.scheme).append("://")
            append(urlEncode(p.secret)).append('@').append(hostForUri(p.host)).append(':').append(p.port)
            val params = buildList {
                add("type" to p.network)
                if (p.security != "none") add("security" to p.security)
                p.sni?.let { add("sni" to it) }
                p.alpn?.let { add("alpn" to it) }
                p.fingerprint?.let { add("fp" to it) }
                p.publicKey?.let { add("pbk" to it) }
                p.shortId?.let { add("sid" to it) }
                p.spiderX?.let { add("spx" to it) }
                p.path?.let { add("path" to it) }
                p.hostHeader?.let { add("host" to it) }
                p.serviceName?.let { add("serviceName" to it) }
                p.flow?.let { add("flow" to it) }
                if (p.allowInsecure) add("allowInsecure" to "1")
            }
            if (params.isNotEmpty()) {
                append('?')
                append(params.joinToString("&") { (k, v) -> "$k=${urlEncode(v)}" })
            }
            append('#').append(urlEncode(p.name))
        }

        Protocol.VMESS -> {
            val payload = Json.obj(
                "v" to Json.str("2"),
                "ps" to Json.str(p.name),
                "add" to Json.str(p.host),
                "port" to Json.str(p.port.toString()),
                "id" to Json.str(p.secret),
                "aid" to Json.str("0"),
                "scy" to p.vmessSecurity?.let(Json::str),
                "net" to Json.str(p.network),
                "type" to Json.str("none"),
                "host" to Json.str(p.hostHeader ?: ""),
                "path" to Json.str(p.path ?: p.serviceName ?: ""),
                "tls" to Json.str(if (p.security == "none") "" else p.security),
                "sni" to Json.str(p.sni ?: ""),
                "alpn" to Json.str(p.alpn ?: ""),
                "fp" to Json.str(p.fingerprint ?: ""),
            ).encode()
            "vmess://" + Base64.getEncoder().encodeToString(payload.toByteArray(StandardCharsets.UTF_8))
        }

        Protocol.SHADOWSOCKS -> buildString {
            append("ss://")
            val userinfo = "${p.method ?: "aes-256-gcm"}:${p.secret}"
            append(
                Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(userinfo.toByteArray(StandardCharsets.UTF_8))
            )
            append('@').append(hostForUri(p.host)).append(':').append(p.port)
            append('#').append(urlEncode(p.name))
        }

        Protocol.AMNEZIAWG -> buildString {
            append("awg://")
            append(urlEncode(p.secret)).append('@').append(hostForUri(p.host)).append(':').append(p.port)
            val params = buildList {
                p.publicKey?.let { add("publickey" to it) }
                p.shortId?.let { add("psk" to it) }
                p.path?.split(',')?.forEach { kv ->
                    val eq = kv.indexOf('=')
                    if (eq > 0) add(kv.substring(0, eq) to kv.substring(eq + 1))
                }
            }
            if (params.isNotEmpty()) {
                append('?')
                append(params.joinToString("&") { (k, v) -> "$k=${urlEncode(v)}" })
            }
            append('#').append(urlEncode(p.name))
        }
    }

    private fun splitHostPort(s: String): Pair<String, Int> {
        // IPv6 literal: [::1]:443
        if (s.startsWith("[")) {
            val end = s.indexOf(']')
            if (end < 0 || end + 1 >= s.length || s[end + 1] != ':') {
                throw ParseException("bad IPv6 host:port '$s'")
            }
            val port = s.substring(end + 2).toIntOrNull()
                ?: throw ParseException("bad port in '$s'")
            return s.substring(1, end) to port
        }
        val colon = s.lastIndexOf(':')
        if (colon <= 0) throw ParseException("missing port in '$s'")
        val port = s.substring(colon + 1).toIntOrNull()
            ?: throw ParseException("bad port in '$s'")
        return s.substring(0, colon) to port
    }

    private fun hostForUri(host: String): String =
        if (host.contains(':')) "[$host]" else host

    private fun parseQuery(query: String): Map<String, String> =
        query.split('&')
            .filter { it.isNotBlank() }
            .associate { kv ->
                val eq = kv.indexOf('=')
                if (eq < 0) urlDecode(kv) to ""
                else urlDecode(kv.substring(0, eq)) to urlDecode(kv.substring(eq + 1))
            }

    private fun urlDecode(s: String): String =
        try {
            URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8)
        } catch (_: IllegalArgumentException) {
            s
        }

    private fun urlEncode(s: String): String =
        URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20")

    /** Accepts standard and url-safe base64, with or without padding. */
    internal fun decodeBase64(s: String): ByteArray {
        val cleaned = s.trim().replace("\n", "").replace("\r", "")
        val padded = when (cleaned.length % 4) {
            2 -> "$cleaned=="
            3 -> "$cleaned="
            else -> cleaned
        }
        return try {
            Base64.getDecoder().decode(padded)
        } catch (_: IllegalArgumentException) {
            Base64.getUrlDecoder().decode(padded)
        }
    }
}
