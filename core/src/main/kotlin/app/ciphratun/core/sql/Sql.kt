package app.ciphratun.core.sql

/**
 * Literal quoting for Ciphra SQL.
 *
 * The Ciphra FFI takes whole SQL statements (no bind parameters yet), so
 * every user-controlled value — profile names, hosts, passwords from
 * share links — must be quoted through here before it is spliced into a
 * statement. Ciphra's lexer follows standard SQL: single-quoted strings
 * with `''` as the escaped quote.
 */
object Sql {
    fun str(value: String): String = "'" + value.replace("'", "''") + "'"

    fun strOrNull(value: String?): String = if (value == null) "NULL" else str(value)

    fun int(value: Int): String = value.toString()

    fun long(value: Long): String = value.toString()

    fun bool(value: Boolean): String = if (value) "1" else "0"
}
