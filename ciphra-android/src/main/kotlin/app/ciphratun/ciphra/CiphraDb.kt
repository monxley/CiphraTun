package app.ciphratun.ciphra

import app.ciphratun.core.json.Json
import app.ciphratun.core.json.JsonValue
import java.io.Closeable
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * A Ciphra database: every row, column name and table name is sealed with
 * ChaCha20-Poly1305 before it reaches flash; the key exists only in this
 * process, derived from the passphrase (Argon2id → HKDF).
 *
 * The native handle is not synchronized, so all calls are funneled through
 * a single-thread executor — callers may use a [CiphraDb] from any thread.
 */
class CiphraDb private constructor(
    private var handle: Long,
    private val executor: ExecutorService,
) : Closeable {

    /**
     * One statement's outcome, mirroring the FFI's per-statement JSON:
     * `{"kind":"rows","columns":[...],"rows":[[...]]}`,
     * `{"kind":"inserted","count":n}`, `{"kind":"created","name":"t"}`, ...
     */
    data class StatementResult(
        val kind: String,
        val columns: List<String> = emptyList(),
        val rows: List<List<JsonValue>> = emptyList(),
        val count: Long = 0,
        val name: String? = null,
    ) {
        /** Rows as column-name → value maps. */
        fun asMaps(): List<Map<String, JsonValue>> =
            rows.map { row -> columns.zip(row).toMap() }
    }

    /** Runs one or more ';'-separated statements. */
    fun execute(sql: String): List<StatementResult> = submit {
        parseResults(CiphraNative.execute(handle, sql))
    }

    /** Convenience for SELECTs: rows of the first row-producing result. */
    fun query(sql: String): List<Map<String, JsonValue>> =
        execute(sql).firstOrNull { it.kind == "rows" }?.asMaps() ?: emptyList()

    override fun close() {
        submit {
            if (handle != 0L) {
                CiphraNative.close(handle)
                handle = 0L
            }
        }
        executor.shutdown()
    }

    private fun <T> submit(block: () -> T): T =
        try {
            executor.submit(block).get()
        } catch (e: java.util.concurrent.ExecutionException) {
            throw e.cause ?: e
        }

    companion object {
        /**
         * Opens (or creates) the database in [dataDir], sealed under
         * [passphrase]. The passphrase array is zeroed before returning.
         */
        fun open(dataDir: String, passphrase: ByteArray): CiphraDb =
            openWith(passphrase) { CiphraNative.open(dataDir, it) }

        /** Connects to a blind ciphra-server; keys never leave this device. */
        fun openRemote(addr: String, passphrase: ByteArray, serverKeyHex: String?): CiphraDb =
            openWith(passphrase) { CiphraNative.openRemote(addr, it, serverKeyHex) }

        private fun openWith(passphrase: ByteArray, opener: (ByteArray) -> Long): CiphraDb {
            val executor = Executors.newSingleThreadExecutor { r ->
                Thread(r, "ciphra-db").apply { isDaemon = true }
            }
            try {
                val handle = executor.submit<Long> { opener(passphrase) }.get()
                return CiphraDb(handle, executor)
            } catch (e: java.util.concurrent.ExecutionException) {
                executor.shutdown()
                throw e.cause ?: e
            } finally {
                passphrase.fill(0)
            }
        }

        fun engineVersion(): String = CiphraNative.version()

        /** Parses the FFI's JSON result array. Exposed for tests. */
        fun parseResults(json: String): List<StatementResult> {
            val arr = Json.parse(json) as? JsonValue.Arr ?: return emptyList()
            return arr.items.mapNotNull { item ->
                val obj = item as? JsonValue.Obj ?: return@mapNotNull null
                StatementResult(
                    kind = obj.str("kind") ?: "unknown",
                    columns = obj.arr("columns")?.items
                        ?.mapNotNull { (it as? JsonValue.Str)?.value }
                        ?: emptyList(),
                    rows = obj.arr("rows")?.items
                        ?.mapNotNull { (it as? JsonValue.Arr)?.items }
                        ?: emptyList(),
                    count = obj.int("count")?.toLong() ?: 0L,
                    name = obj.str("name"),
                )
            }
        }
    }
}
