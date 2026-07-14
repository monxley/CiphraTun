package app.ciphratun.data

import app.ciphratun.core.json.JsonValue

/** Typed readers for one result row (column-name → JsonValue). */
internal fun Map<String, JsonValue>.text(key: String): String? =
    when (val v = this[key]) {
        is JsonValue.Str -> v.value
        is JsonValue.Num -> if (v.isIntegral) v.value.toLong().toString() else v.value.toString()
        else -> null
    }

internal fun Map<String, JsonValue>.long(key: String): Long? =
    when (val v = this[key]) {
        is JsonValue.Num -> v.value.toLong()
        is JsonValue.Str -> v.value.toLongOrNull()
        else -> null
    }

internal fun Map<String, JsonValue>.int(key: String): Int? = long(key)?.toInt()

internal fun Map<String, JsonValue>.bool(key: String): Boolean = (long(key) ?: 0L) != 0L
