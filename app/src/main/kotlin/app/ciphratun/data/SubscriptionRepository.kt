package app.ciphratun.data

import app.ciphratun.core.json.JsonValue
import app.ciphratun.core.parser.Subscription
import app.ciphratun.core.sql.Sql
import java.util.concurrent.atomic.AtomicLong

class SubscriptionRepository(
    private val database: AppDatabase,
    private val profiles: ProfileRepository,
    private val audit: AuditRepository,
) {
    private val db get() = database.db

    data class Sub(val id: Long, val name: String, val url: String, val lastUpdate: Long)

    private val nextId: AtomicLong by lazy {
        val max = db.query("SELECT max(id) FROM subscriptions")
            .firstOrNull()?.values?.firstOrNull()
            ?.let { (it as? JsonValue.Num)?.value?.toLong() } ?: 0L
        AtomicLong(max)
    }

    fun list(): List<Sub> =
        db.query("SELECT * FROM subscriptions ORDER BY id").map { row ->
            Sub(
                id = row.long("id") ?: 0,
                name = row.text("name") ?: "",
                url = row.text("url") ?: "",
                lastUpdate = row.long("last_update") ?: 0,
            )
        }

    fun add(name: String, url: String): Sub {
        val sub = Sub(nextId.incrementAndGet(), name, url, 0)
        db.execute(
            "INSERT INTO subscriptions VALUES (${Sql.long(sub.id)}, " +
                "${Sql.str(sub.name)}, ${Sql.str(sub.url)}, 0)",
        )
        audit.append("subscription.add", "$name ($url)")
        return sub
    }

    fun delete(id: Long) {
        db.execute(
            "BEGIN; DELETE FROM profiles WHERE subscription_id = ${Sql.long(id)}; " +
                "DELETE FROM subscriptions WHERE id = ${Sql.long(id)}; COMMIT",
        )
        audit.append("subscription.delete", id.toString())
    }

    /** Applies a fetched subscription body; returns (imported, rejected). */
    fun applyFetchedBody(sub: Sub, body: String): Pair<Int, Int> {
        val decoded = Subscription.decode(body)
        profiles.replaceForSubscription(sub.id, decoded.profiles)
        db.execute(
            "UPDATE subscriptions SET last_update = ${Sql.long(System.currentTimeMillis())} " +
                "WHERE id = ${Sql.long(sub.id)}",
        )
        return decoded.profiles.size to decoded.rejected.size
    }
}
