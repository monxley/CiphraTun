package app.ciphratun.data

import app.ciphratun.core.json.JsonValue
import app.ciphratun.core.model.Profile
import app.ciphratun.core.model.Protocol
import app.ciphratun.core.sql.Sql
import java.util.concurrent.atomic.AtomicLong

class ProfileRepository(
    private val database: AppDatabase,
    private val audit: AuditRepository,
) {
    private val db get() = database.db

    // Ciphra has no AUTOINCREMENT; ids are allocated app-side. Seeded from
    // max(id) once per process, then monotonic — inserts are serialized by
    // CiphraDb's single executor anyway.
    private val nextId: AtomicLong by lazy {
        val max = db.query("SELECT max(id) FROM profiles")
            .firstOrNull()?.values?.firstOrNull()
            ?.let { (it as? JsonValue.Num)?.value?.toLong() } ?: 0L
        AtomicLong(maxOf(max, System.currentTimeMillis() % 1_000_000_000L))
    }

    fun list(): List<Profile> =
        db.query("SELECT * FROM profiles ORDER BY created_at, id").map(::fromRow)

    fun get(id: Long): Profile? =
        db.query("SELECT * FROM profiles WHERE id = ${Sql.long(id)}")
            .firstOrNull()?.let(::fromRow)

    fun add(profile: Profile): Profile {
        val assigned = profile.copy(
            id = nextId.incrementAndGet(),
            createdAt = System.currentTimeMillis(),
        )
        db.execute(insertSql(assigned))
        audit.append("profile.add", "${assigned.protocol.scheme}://${assigned.host}:${assigned.port} (${assigned.name})")
        return assigned
    }

    fun update(profile: Profile) {
        db.execute(
            """UPDATE profiles SET
                name = ${Sql.str(profile.name)},
                protocol = ${Sql.str(profile.protocol.scheme)},
                host = ${Sql.str(profile.host)},
                port = ${Sql.int(profile.port)},
                secret = ${Sql.str(profile.secret)},
                network = ${Sql.str(profile.network)},
                security = ${Sql.str(profile.security)},
                sni = ${Sql.strOrNull(profile.sni)},
                alpn = ${Sql.strOrNull(profile.alpn)},
                fp = ${Sql.strOrNull(profile.fingerprint)},
                pbk = ${Sql.strOrNull(profile.publicKey)},
                sid = ${Sql.strOrNull(profile.shortId)},
                spx = ${Sql.strOrNull(profile.spiderX)},
                path = ${Sql.strOrNull(profile.path)},
                host_header = ${Sql.strOrNull(profile.hostHeader)},
                service_name = ${Sql.strOrNull(profile.serviceName)},
                flow = ${Sql.strOrNull(profile.flow)},
                method = ${Sql.strOrNull(profile.method)},
                vmess_security = ${Sql.strOrNull(profile.vmessSecurity)},
                allow_insecure = ${Sql.bool(profile.allowInsecure)},
                latency_ms = ${Sql.long(profile.latencyMs)}
            WHERE id = ${Sql.long(profile.id)}""",
        )
        audit.append("profile.update", "${profile.id}: ${profile.name}")
    }

    fun setLatency(id: Long, latencyMs: Long) {
        db.execute("UPDATE profiles SET latency_ms = ${Sql.long(latencyMs)} WHERE id = ${Sql.long(id)}")
    }

    fun delete(id: Long) {
        val name = get(id)?.name ?: id.toString()
        db.execute("DELETE FROM profiles WHERE id = ${Sql.long(id)}")
        audit.append("profile.delete", name)
    }

    /**
     * Replaces all profiles belonging to [subscriptionId] with [profiles]
     * in one atomic Ciphra transaction: a crash mid-refresh cannot leave a
     * half-updated server list.
     */
    fun replaceForSubscription(subscriptionId: Long, profiles: List<Profile>): List<Profile> {
        val assigned = profiles.map {
            it.copy(
                id = nextId.incrementAndGet(),
                subscriptionId = subscriptionId,
                createdAt = System.currentTimeMillis(),
            )
        }
        val statements = buildString {
            append("BEGIN; ")
            append("DELETE FROM profiles WHERE subscription_id = ${Sql.long(subscriptionId)}; ")
            for (p in assigned) append(insertSql(p)).append("; ")
            append("COMMIT")
        }
        db.execute(statements)
        audit.append("subscription.refresh", "id=$subscriptionId, ${assigned.size} profiles")
        return assigned
    }

    private fun insertSql(p: Profile): String =
        "INSERT INTO profiles VALUES (" +
            "${Sql.long(p.id)}, ${Sql.str(p.name)}, ${Sql.str(p.protocol.scheme)}, " +
            "${Sql.str(p.host)}, ${Sql.int(p.port)}, ${Sql.str(p.secret)}, " +
            "${Sql.str(p.network)}, ${Sql.str(p.security)}, ${Sql.strOrNull(p.sni)}, " +
            "${Sql.strOrNull(p.alpn)}, ${Sql.strOrNull(p.fingerprint)}, ${Sql.strOrNull(p.publicKey)}, " +
            "${Sql.strOrNull(p.shortId)}, ${Sql.strOrNull(p.spiderX)}, ${Sql.strOrNull(p.path)}, " +
            "${Sql.strOrNull(p.hostHeader)}, ${Sql.strOrNull(p.serviceName)}, ${Sql.strOrNull(p.flow)}, " +
            "${Sql.strOrNull(p.method)}, ${Sql.strOrNull(p.vmessSecurity)}, ${Sql.bool(p.allowInsecure)}, " +
            "${Sql.long(p.subscriptionId)}, ${Sql.long(p.latencyMs)}, ${Sql.long(p.createdAt)})"

    private fun fromRow(row: Map<String, JsonValue>): Profile = Profile(
        id = row.long("id") ?: 0,
        name = row.text("name") ?: "",
        protocol = Protocol.fromScheme(row.text("protocol") ?: "") ?: Protocol.VLESS,
        host = row.text("host") ?: "",
        port = row.int("port") ?: 1,
        secret = row.text("secret") ?: "",
        network = row.text("network") ?: "tcp",
        security = row.text("security") ?: "none",
        sni = row.text("sni"),
        alpn = row.text("alpn"),
        fingerprint = row.text("fp"),
        publicKey = row.text("pbk"),
        shortId = row.text("sid"),
        spiderX = row.text("spx"),
        path = row.text("path"),
        hostHeader = row.text("host_header"),
        serviceName = row.text("service_name"),
        flow = row.text("flow"),
        method = row.text("method"),
        vmessSecurity = row.text("vmess_security"),
        allowInsecure = row.bool("allow_insecure"),
        subscriptionId = row.long("subscription_id") ?: 0,
        latencyMs = row.long("latency_ms") ?: -1,
        createdAt = row.long("created_at") ?: 0,
    )
}
