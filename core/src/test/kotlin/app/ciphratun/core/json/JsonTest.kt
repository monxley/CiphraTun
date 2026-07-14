package app.ciphratun.core.json

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class JsonTest {

    @Test
    fun `round-trips a nested document`() {
        val doc = Json.obj(
            "name" to Json.str("профиль \"основной\"\n"),
            "port" to Json.num(443),
            "ratio" to Json.num(0.5),
            "on" to Json.bool(true),
            "off" to Json.bool(false),
            "nothing" to JsonValue.Null,
            "tags" to Json.arr(Json.str("a"), Json.str("b")),
            "inner" to Json.obj("k" to Json.str("v")),
        )
        val reparsed = Json.parse(doc.encode()) as JsonValue.Obj
        assertEquals(doc, reparsed)
    }

    @Test
    fun `parses numbers strings and escapes`() {
        val v = Json.parse("""{"a": -1.5e2, "b": "xA\n", "c": [1,2,3]}""") as JsonValue.Obj
        assertEquals(-150.0, (v["a"] as JsonValue.Num).value, 1e-9)
        assertEquals("xA\n", (v["b"] as JsonValue.Str).value)
        assertEquals(3, (v["c"] as JsonValue.Arr).items.size)
    }

    @Test
    fun `integral numbers encode without decimal point`() {
        assertEquals("{\"p\":443}", Json.obj("p" to Json.num(443)).encode())
    }

    @Test
    fun `str helper stringifies numeric ports the way vmess payloads need`() {
        val v = Json.parse("""{"port": 443}""") as JsonValue.Obj
        assertEquals("443", v.str("port"))
        val s = Json.parse("""{"port": "443"}""") as JsonValue.Obj
        assertEquals(443, s.int("port"))
    }

    @Test
    fun `null-valued builder fields are omitted`() {
        val doc = Json.obj("keep" to Json.str("x"), "drop" to null)
        assertTrue(doc.encode() == "{\"keep\":\"x\"}")
    }

    @Test(expected = IllegalArgumentException::class)
    fun `trailing garbage is rejected`() {
        Json.parse("{} junk")
    }
}
