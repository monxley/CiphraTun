package app.ciphratun.core.json

/**
 * A deliberately small JSON codec.
 *
 * CiphraTun follows Ciphra's supply-chain rule — the standard library and
 * this repository — so instead of pulling a serialization framework the
 * core module carries its own ~200-line JSON value model. It covers what
 * the app needs: vmess:// payloads, Ciphra result sets, and generated
 * Xray configs.
 */
sealed class JsonValue {
    object Null : JsonValue()
    data class Bool(val value: Boolean) : JsonValue()
    data class Num(val value: Double) : JsonValue() {
        val isIntegral: Boolean get() = value.isFinite() && value == Math.floor(value) && !value.isNaN()
    }
    data class Str(val value: String) : JsonValue()
    data class Arr(val items: List<JsonValue>) : JsonValue()
    data class Obj(val fields: Map<String, JsonValue>) : JsonValue() {
        operator fun get(key: String): JsonValue? = fields[key]

        /** String value of [key]; numbers/bools are stringified, which is what
         *  vmess payloads need (ports arrive both as 443 and as "443"). */
        fun str(key: String): String? = when (val v = fields[key]) {
            null, is Null -> null
            is Str -> v.value
            is Num -> if (v.isIntegral) v.value.toLong().toString() else v.value.toString()
            is Bool -> v.value.toString()
            else -> null
        }

        fun int(key: String): Int? = when (val v = fields[key]) {
            is Num -> v.value.toInt()
            is Str -> v.value.toIntOrNull()
            else -> null
        }

        fun obj(key: String): Obj? = fields[key] as? Obj
        fun arr(key: String): Arr? = fields[key] as? Arr
    }

    fun encode(): String = StringBuilder().also { write(it) }.toString()

    private fun write(sb: StringBuilder) {
        when (this) {
            is Null -> sb.append("null")
            is Bool -> sb.append(if (value) "true" else "false")
            is Num -> sb.append(if (isIntegral) value.toLong().toString() else value.toString())
            is Str -> writeString(sb, value)
            is Arr -> {
                sb.append('[')
                items.forEachIndexed { i, v ->
                    if (i > 0) sb.append(',')
                    v.write(sb)
                }
                sb.append(']')
            }
            is Obj -> {
                sb.append('{')
                var first = true
                for ((k, v) in fields) {
                    if (!first) sb.append(',')
                    first = false
                    writeString(sb, k)
                    sb.append(':')
                    v.write(sb)
                }
                sb.append('}')
            }
        }
    }

    companion object {
        private fun writeString(sb: StringBuilder, s: String) {
            sb.append('"')
            for (c in s) {
                when (c) {
                    '"' -> sb.append("\\\"")
                    '\\' -> sb.append("\\\\")
                    '\n' -> sb.append("\\n")
                    '\r' -> sb.append("\\r")
                    '\t' -> sb.append("\\t")
                    '\b' -> sb.append("\\b")
                    '\u000C' -> sb.append("\\f")
                    else -> if (c < ' ') sb.append("\\u%04x".format(c.code)) else sb.append(c)
                }
            }
            sb.append('"')
        }
    }
}

/** Builder helpers so config-generation code reads declaratively. */
object Json {
    fun obj(vararg fields: Pair<String, JsonValue?>): JsonValue.Obj =
        JsonValue.Obj(linkedMapOf<String, JsonValue>().apply {
            for ((k, v) in fields) if (v != null) put(k, v)
        })

    fun arr(vararg items: JsonValue): JsonValue.Arr = JsonValue.Arr(items.toList())
    fun arr(items: List<JsonValue>): JsonValue.Arr = JsonValue.Arr(items)
    fun str(v: String): JsonValue.Str = JsonValue.Str(v)
    fun num(v: Int): JsonValue.Num = JsonValue.Num(v.toDouble())
    fun num(v: Long): JsonValue.Num = JsonValue.Num(v.toDouble())
    fun num(v: Double): JsonValue.Num = JsonValue.Num(v)
    fun bool(v: Boolean): JsonValue.Bool = JsonValue.Bool(v)

    fun parse(text: String): JsonValue = Parser(text).run {
        val v = parseValue()
        skipWs()
        require(atEnd()) { "trailing data at offset $pos" }
        v
    }

    private class Parser(val text: String) {
        var pos = 0

        fun atEnd() = pos >= text.length

        fun skipWs() {
            while (pos < text.length && text[pos].isWhitespace()) pos++
        }

        private fun fail(msg: String): Nothing =
            throw IllegalArgumentException("invalid JSON at offset $pos: $msg")

        private fun expect(c: Char) {
            if (atEnd() || text[pos] != c) fail("expected '$c'")
            pos++
        }

        fun parseValue(): JsonValue {
            skipWs()
            if (atEnd()) fail("unexpected end of input")
            return when (text[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> JsonValue.Str(parseString())
                't' -> parseLiteral("true", JsonValue.Bool(true))
                'f' -> parseLiteral("false", JsonValue.Bool(false))
                'n' -> parseLiteral("null", JsonValue.Null)
                else -> parseNumber()
            }
        }

        private fun parseLiteral(lit: String, value: JsonValue): JsonValue {
            if (!text.startsWith(lit, pos)) fail("expected '$lit'")
            pos += lit.length
            return value
        }

        private fun parseObject(): JsonValue.Obj {
            expect('{')
            val fields = linkedMapOf<String, JsonValue>()
            skipWs()
            if (!atEnd() && text[pos] == '}') {
                pos++
                return JsonValue.Obj(fields)
            }
            while (true) {
                skipWs()
                val key = parseString()
                skipWs()
                expect(':')
                fields[key] = parseValue()
                skipWs()
                if (atEnd()) fail("unterminated object")
                when (text[pos]) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return JsonValue.Obj(fields)
                    }
                    else -> fail("expected ',' or '}'")
                }
            }
        }

        private fun parseArray(): JsonValue.Arr {
            expect('[')
            val items = mutableListOf<JsonValue>()
            skipWs()
            if (!atEnd() && text[pos] == ']') {
                pos++
                return JsonValue.Arr(items)
            }
            while (true) {
                items.add(parseValue())
                skipWs()
                if (atEnd()) fail("unterminated array")
                when (text[pos]) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return JsonValue.Arr(items)
                    }
                    else -> fail("expected ',' or ']'")
                }
            }
        }

        private fun parseString(): String {
            expect('"')
            val sb = StringBuilder()
            while (true) {
                if (atEnd()) fail("unterminated string")
                when (val c = text[pos++]) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (atEnd()) fail("unterminated escape")
                        when (val e = text[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'u' -> {
                                if (pos + 4 > text.length) fail("truncated \\u escape")
                                val hex = text.substring(pos, pos + 4)
                                pos += 4
                                sb.append(hex.toInt(16).toChar())
                            }
                            else -> fail("bad escape '\\$e'")
                        }
                    }
                    else -> sb.append(c)
                }
            }
        }

        private fun parseNumber(): JsonValue.Num {
            val start = pos
            if (!atEnd() && (text[pos] == '-' || text[pos] == '+')) pos++
            while (!atEnd() && (text[pos].isDigit() || text[pos] in ".eE+-")) pos++
            val slice = text.substring(start, pos)
            val value = slice.toDoubleOrNull() ?: fail("bad number '$slice'")
            return JsonValue.Num(value)
        }
    }
}
