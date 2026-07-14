package app.ciphratun.ciphra

import app.ciphratun.core.json.JsonValue
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * The fixture strings below are byte-for-byte outputs captured from the
 * real engine (ciphra-ffi v0.0.1) — if the FFI encoding changes, these
 * tests are the tripwire.
 */
class CiphraDbParseTest {

    @Test
    fun `parses rows result`() {
        val results = CiphraDb.parseResults(
            """[{"kind":"rows","columns":["id","name","port","lat","note"],"rows":[[1,"о'хара",443,12.5,null]]}]"""
        )
        assertEquals(1, results.size)
        val r = results[0]
        assertEquals("rows", r.kind)
        assertEquals(listOf("id", "name", "port", "lat", "note"), r.columns)
        val row = r.asMaps().single()
        assertEquals(1, (row["id"] as JsonValue.Num).value.toInt())
        assertEquals("о'хара", (row["name"] as JsonValue.Str).value)
        assertEquals(12.5, (row["lat"] as JsonValue.Num).value, 1e-9)
        assertEquals(JsonValue.Null, row["note"])
    }

    @Test
    fun `parses multi-statement transaction result`() {
        val results = CiphraDb.parseResults(
            """[{"kind":"begin"},{"kind":"inserted","count":1},{"kind":"committed"}]"""
        )
        assertEquals(listOf("begin", "inserted", "committed"), results.map { it.kind })
        assertEquals(1, results[1].count)
    }

    @Test
    fun `parses ddl and mutation results`() {
        val created = CiphraDb.parseResults("""[{"kind":"created","name":"profiles"}]""").single()
        assertEquals("profiles", created.name)
        val deleted = CiphraDb.parseResults("""[{"kind":"deleted","count":3}]""").single()
        assertEquals(3, deleted.count)
    }
}
