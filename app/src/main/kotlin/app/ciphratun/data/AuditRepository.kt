package app.ciphratun.data

import app.ciphratun.core.sql.Sql
import java.util.concurrent.atomic.AtomicLong

/**
 * The app-level audit log — one of CiphraTun's signature features.
 *
 * Every configuration change (profile added, subscription refreshed,
 * tunnel started/stopped, backup exported) is recorded here. Because the
 * table lives in Ciphra, each entry is also covered by the engine's
 * tamper-evident hash chain: the entry is appended in the same atomic
 * commit as the data it describes, and rewriting history without the
 * passphrase is detectable.
 */
class AuditRepository(private val database: AppDatabase) {
    private val db get() = database.db

    data class Entry(val id: Long, val ts: Long, val event: String, val details: String)

    private val nextId: AtomicLong by lazy {
        val max = db.query("SELECT max(id) FROM audit_log")
            .firstOrNull()?.values?.firstOrNull()
            ?.let { (it as? app.ciphratun.core.json.JsonValue.Num)?.value?.toLong() } ?: 0L
        AtomicLong(max)
    }

    fun append(event: String, details: String) {
        db.execute(
            "INSERT INTO audit_log VALUES (${Sql.long(nextId.incrementAndGet())}, " +
                "${Sql.long(System.currentTimeMillis())}, ${Sql.str(event)}, ${Sql.str(details)})",
        )
    }

    fun list(limit: Int = 200): List<Entry> =
        db.query("SELECT * FROM audit_log ORDER BY id DESC LIMIT ${Sql.int(limit)}").map { row ->
            Entry(
                id = row.long("id") ?: 0,
                ts = row.long("ts") ?: 0,
                event = row.text("event") ?: "",
                details = row.text("details") ?: "",
            )
        }
}
