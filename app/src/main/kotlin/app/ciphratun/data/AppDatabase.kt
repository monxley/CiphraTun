package app.ciphratun.data

import app.ciphratun.ciphra.CiphraDb
import app.ciphratun.ciphra.CiphraException
import java.io.File

/**
 * The app's single Ciphra database.
 *
 * Everything CiphraTun persists — profiles, subscriptions, settings, the
 * audit log — lives here, which means it is encrypted at rest by
 * construction: row values, column names and even table names reach flash
 * only as ChaCha20-Poly1305 ciphertext. There is no Room, no SQLite, no
 * SharedPreferences with secrets, and nothing greppable in /data.
 */
class AppDatabase private constructor(val db: CiphraDb) {

    fun close() = db.close()

    companion object {
        const val DIR_NAME = "ciphra"

        private val SCHEMA = listOf(
            """CREATE TABLE profiles (
                id INT PRIMARY KEY,
                name TEXT, protocol TEXT, host TEXT, port INT, secret TEXT,
                network TEXT, security TEXT, sni TEXT, alpn TEXT, fp TEXT,
                pbk TEXT, sid TEXT, spx TEXT, path TEXT, host_header TEXT,
                service_name TEXT, flow TEXT, method TEXT, vmess_security TEXT,
                allow_insecure INT, subscription_id INT, latency_ms INT,
                created_at INT
            )""",
            """CREATE TABLE subscriptions (
                id INT PRIMARY KEY,
                name TEXT, url TEXT, last_update INT
            )""",
            """CREATE TABLE settings (
                skey TEXT PRIMARY KEY,
                val TEXT
            )""",
            """CREATE TABLE audit_log (
                id INT PRIMARY KEY,
                ts INT, event TEXT, details TEXT
            )""",
            "CREATE INDEX ON profiles (subscription_id)",
        )

        fun open(baseDir: File, passphrase: ByteArray): AppDatabase =
            openDir(File(baseDir, DIR_NAME), passphrase)

        fun openDir(dataDir: File, passphrase: ByteArray): AppDatabase {
            dataDir.mkdirs()
            val db = CiphraDb.open(dataDir.absolutePath, passphrase)
            // Ciphra has no IF NOT EXISTS yet, so bootstrap by attempting
            // each DDL statement and ignoring "already exists".
            for (stmt in SCHEMA) {
                try {
                    db.execute(stmt)
                } catch (e: CiphraException) {
                    if (e.message?.contains("already exists") != true) {
                        db.close()
                        throw e
                    }
                }
            }
            return AppDatabase(db)
        }
    }
}
