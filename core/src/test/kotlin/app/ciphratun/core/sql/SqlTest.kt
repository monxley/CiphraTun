package app.ciphratun.core.sql

import org.junit.Assert.assertEquals
import org.junit.Test

class SqlTest {

    @Test
    fun `quotes and doubles embedded quotes`() {
        assertEquals("'o''hare'", Sql.str("o'hare"))
        assertEquals("''", Sql.str(""))
        assertEquals("'многа ''кавычек'''''", Sql.str("многа 'кавычек''"))
    }

    @Test
    fun `null becomes NULL`() {
        assertEquals("NULL", Sql.strOrNull(null))
        assertEquals("'x'", Sql.strOrNull("x"))
    }

    @Test
    fun `bool maps to int`() {
        assertEquals("1", Sql.bool(true))
        assertEquals("0", Sql.bool(false))
    }
}
