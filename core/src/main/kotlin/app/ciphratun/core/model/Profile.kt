package app.ciphratun.core.model

enum class Protocol(val scheme: String) {
    VLESS("vless"),
    VMESS("vmess"),
    TROJAN("trojan"),
    SHADOWSOCKS("ss"),
    AMNEZIAWG("awg");

    companion object {
        fun fromScheme(scheme: String): Protocol? =
            entries.firstOrNull { it.scheme == scheme.lowercase() }
    }
}

/**
 * One proxy server profile — the unit CiphraTun stores (sealed inside
 * Ciphra) and turns into an Xray outbound.
 *
 * The model is intentionally flat: every field maps to one column of the
 * encrypted `profiles` table, so nothing here ever needs an intermediate
 * plaintext serialization on disk.
 */
data class Profile(
    val id: Long = 0,
    val name: String,
    val protocol: Protocol,
    val host: String,
    val port: Int,
    /** UUID for vless/vmess, password for trojan/shadowsocks. */
    val secret: String,
    /** Transport: tcp | ws | grpc | httpupgrade | xhttp. */
    val network: String = "tcp",
    /** Stream security: none | tls | reality. */
    val security: String = "none",
    val sni: String? = null,
    val alpn: String? = null,
    /** uTLS fingerprint (chrome, firefox, safari, random, ...). */
    val fingerprint: String? = null,
    /** REALITY public key (pbk). */
    val publicKey: String? = null,
    /** REALITY short id (sid). */
    val shortId: String? = null,
    /** REALITY spiderX. */
    val spiderX: String? = null,
    /** ws/httpupgrade/xhttp path. */
    val path: String? = null,
    /** ws/httpupgrade Host header. */
    val hostHeader: String? = null,
    /** gRPC serviceName. */
    val serviceName: String? = null,
    /** VLESS flow, e.g. xtls-rprx-vision. */
    val flow: String? = null,
    /** Shadowsocks cipher, e.g. aes-256-gcm, 2022-blake3-aes-256-gcm. */
    val method: String? = null,
    /** VMess security (scy): auto | aes-128-gcm | chacha20-poly1305 | none. */
    val vmessSecurity: String? = null,
    /** Allow insecure TLS (never default). */
    val allowInsecure: Boolean = false,
    /** Owning subscription id, 0 = added manually. */
    val subscriptionId: Long = 0,
    /** Last measured TCP handshake latency in ms, -1 = untested. */
    val latencyMs: Long = -1,
    val createdAt: Long = 0,
) {
    init {
        require(port in 1..65535) { "port out of range: $port" }
        require(host.isNotBlank()) { "host must not be blank" }
        require(secret.isNotBlank()) { "secret must not be blank" }
    }
}
