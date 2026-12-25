package app.ciphratun.core.crypto

/**
 * BLAKE2b (RFC 7693), the hash Argon2 is built on.
 *
 * Pure Kotlin, no third-party crypto provider — same supply-chain rule as
 * the rest of `:core`. Supports keyed hashing and variable digest lengths
 * so Argon2's H and H' constructions can sit on top unchanged.
 */
object Blake2b {

    private val IV = longArrayOf(
        0x6a09e667f3bcc908uL.toLong(),
        0xbb67ae8584caa73buL.toLong(),
        0x3c6ef372fe94f82buL.toLong(),
        0xa54ff53a5f1d36f1uL.toLong(),
        0x510e527fade682d1uL.toLong(),
        0x9b05688c2b3e6c1fuL.toLong(),
        0x1f83d9abfb41bd6buL.toLong(),
        0x5be0cd19137e2179uL.toLong(),
    )

    private val SIGMA = arrayOf(
        intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
        intArrayOf(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
        intArrayOf(11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
        intArrayOf(7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
        intArrayOf(9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
        intArrayOf(2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
        intArrayOf(12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
        intArrayOf(13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
        intArrayOf(6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
        intArrayOf(10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
        intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
        intArrayOf(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
    )

    fun digest(input: ByteArray, outLen: Int = 64, key: ByteArray = ByteArray(0)): ByteArray {
        require(outLen in 1..64) { "BLAKE2b digest length must be 1..64" }
        require(key.size <= 64) { "BLAKE2b key must be at most 64 bytes" }

        val h = IV.copyOf()
        h[0] = h[0] xor 0x01010000L xor ((key.size.toLong() and 0xff) shl 8) xor (outLen.toLong() and 0xff)

        val buffer = ByteArray(128)
        var buffered = 0
        var compressed = 0L

        if (key.isNotEmpty()) {
            key.copyInto(buffer)
            buffered = 128
        }

        var offset = 0
        while (offset < input.size) {
            if (buffered == 128) {
                compressed += 128
                compress(h, buffer, compressed, last = false)
                buffered = 0
            }
            val take = minOf(128 - buffered, input.size - offset)
            input.copyInto(buffer, buffered, offset, offset + take)
            buffered += take
            offset += take
        }

        for (i in buffered until 128) buffer[i] = 0
        compressed += buffered
        compress(h, buffer, compressed, last = true)

        val out = ByteArray(outLen)
        var written = 0
        var word = 0
        while (written < outLen) {
            val v = h[word++]
            var shift = 0
            while (shift < 64 && written < outLen) {
                out[written++] = (v ushr shift).toByte()
                shift += 8
            }
        }
        return out
    }

    private fun compress(h: LongArray, block: ByteArray, counter: Long, last: Boolean) {
        val m = LongArray(16)
        for (i in 0 until 16) {
            var v = 0L
            val base = i * 8
            for (b in 0 until 8) {
                v = v or ((block[base + b].toLong() and 0xff) shl (8 * b))
            }
            m[i] = v
        }

        val v = LongArray(16)
        for (i in 0 until 8) {
            v[i] = h[i]
            v[i + 8] = IV[i]
        }
        v[12] = v[12] xor counter
        if (last) v[14] = v[14] xor -1L

        for (round in 0 until 12) {
            val s = SIGMA[round]
            mix(v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            mix(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            mix(v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            mix(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            mix(v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            mix(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            mix(v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            mix(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        }

        for (i in 0 until 8) {
            h[i] = h[i] xor v[i] xor v[i + 8]
        }
    }

    private fun mix(v: LongArray, a: Int, b: Int, c: Int, d: Int, x: Long, y: Long) {
        v[a] = v[a] + v[b] + x
        v[d] = rotr(v[d] xor v[a], 32)
        v[c] = v[c] + v[d]
        v[b] = rotr(v[b] xor v[c], 24)
        v[a] = v[a] + v[b] + y
        v[d] = rotr(v[d] xor v[a], 16)
        v[c] = v[c] + v[d]
        v[b] = rotr(v[b] xor v[c], 63)
    }

    private fun rotr(x: Long, n: Int): Long = (x ushr n) or (x shl (64 - n))
}
