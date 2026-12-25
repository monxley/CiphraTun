package app.ciphratun.core.crypto

/**
 * Argon2id (RFC 9106) PIN / passphrase KDF.
 *
 * Hybrid addressing: the first half of the first pass is data-independent
 * (Argon2i) and the rest is data-dependent (Argon2d). Memory-hard, so a
 * stolen vault file cannot be brute-forced at GPU speeds the way a raw
 * SHA-256 PIN check could.
 *
 * Production defaults follow OWASP's interactive recommendation
 * (m = 19 MiB, t = 2, p = 1). Unit tests use a tiny parameter set.
 */
object Argon2id {

    const val VERSION = 0x13
    const val TYPE_ID = 2
    const val BLOCK_BYTES = 1024
    private const val QWORDS = 128
    private const val SYNC_POINTS = 4
    private const val ADDRESSES_PER_BLOCK = 128

    data class Params(
        val memoryKiB: Int,
        val iterations: Int,
        val parallelism: Int,
        val tagLength: Int = 32,
    ) {
        init {
            require(memoryKiB >= 8 * parallelism) { "Argon2 memory too small for parallelism" }
            require(iterations >= 1) { "Argon2 iterations must be >= 1" }
            require(parallelism >= 1) { "Argon2 parallelism must be >= 1" }
            require(tagLength >= 4) { "Argon2 tag length must be >= 4" }
        }

        companion object {
            /** OWASP interactive: 19 MiB, 2 passes, 1 lane. */
            val PRODUCTION = Params(memoryKiB = 19_456, iterations = 2, parallelism = 1)

            /** Tiny parameters for JVM unit tests and RFC 9106 vectors. */
            val TEST = Params(memoryKiB = 32, iterations = 3, parallelism = 4, tagLength = 32)
        }
    }

    fun hash(
        password: ByteArray,
        salt: ByteArray,
        params: Params = Params.PRODUCTION,
        secret: ByteArray = ByteArray(0),
        associatedData: ByteArray = ByteArray(0),
    ): ByteArray {
        require(salt.size >= 8) { "Argon2 salt must be at least 8 bytes" }

        val p = params.parallelism
        val memoryBlocks = alignMemory(params.memoryKiB, p)
        val laneLength = memoryBlocks / p
        val segmentLength = laneLength / SYNC_POINTS

        val h0 = initialHash(password, salt, params, secret, associatedData)
        val memory = Array(memoryBlocks) { LongArray(QWORDS) }

        for (lane in 0 until p) {
            fillFirstBlock(memory[lane * laneLength], h0, lane, 0)
            fillFirstBlock(memory[lane * laneLength + 1], h0, lane, 1)
        }

        val addressBlock = LongArray(QWORDS)
        val inputBlock = LongArray(QWORDS)
        val zeroBlock = LongArray(QWORDS)

        for (pass in 0 until params.iterations) {
            for (slice in 0 until SYNC_POINTS) {
                for (lane in 0 until p) {
                    val dataIndependent = pass == 0 && slice < SYNC_POINTS / 2
                    if (dataIndependent) {
                        zeroBlock.fill(0)
                        inputBlock.fill(0)
                        inputBlock[0] = pass.toLong()
                        inputBlock[1] = lane.toLong()
                        inputBlock[2] = slice.toLong()
                        inputBlock[3] = memoryBlocks.toLong()
                        inputBlock[4] = params.iterations.toLong()
                        inputBlock[5] = TYPE_ID.toLong()
                    }

                    var startIndex = 0
                    if (pass == 0 && slice == 0) {
                        startIndex = 2
                        if (dataIndependent) {
                            inputBlock[6] = 1
                            nextAddresses(addressBlock, inputBlock, zeroBlock)
                        }
                    }

                    val laneStart = lane * laneLength
                    for (index in startIndex until segmentLength) {
                        val current = laneStart + slice * segmentLength + index
                        val prev = if (current % laneLength == 0) current + laneLength - 1 else current - 1

                        val pseudoRand = if (dataIndependent) {
                            if (index % ADDRESSES_PER_BLOCK == 0) {
                                inputBlock[6] = inputBlock[6] + 1
                                nextAddresses(addressBlock, inputBlock, zeroBlock)
                            }
                            addressBlock[index % ADDRESSES_PER_BLOCK]
                        } else {
                            memory[prev][0]
                        }

                        val refLane = if (pass == 0 && slice == 0) {
                            lane
                        } else {
                            ((pseudoRand ushr 32) % p.toLong()).toInt().let { if (it < 0) it + p else it }
                        }
                        val refIndex = referenceIndex(
                            pass, slice, index, laneLength, segmentLength,
                            sameLane = refLane == lane,
                            pseudoRand = pseudoRand,
                        )
                        val refBlock = memory[refLane * laneLength + refIndex]
                        compress(memory[current], memory[prev], refBlock, xor = pass > 0)
                    }
                }
            }
        }

        val blockC = LongArray(QWORDS)
        for (lane in 0 until p) {
            xorBlock(blockC, memory[lane * laneLength + laneLength - 1])
        }
        val raw = blockToBytes(blockC)
        val tag = hashVariable(raw, params.tagLength)

        h0.fill(0)
        raw.fill(0)
        for (block in memory) block.fill(0)
        return tag
    }

    private fun alignMemory(memoryKiB: Int, parallelism: Int): Int {
        val min = 8 * parallelism
        val requested = maxOf(memoryKiB, min)
        return requested - (requested % (SYNC_POINTS * parallelism))
    }

    private fun initialHash(
        password: ByteArray,
        salt: ByteArray,
        params: Params,
        secret: ByteArray,
        associatedData: ByteArray,
    ): ByteArray {
        val buf = ByteArray(
            4 * 10 + password.size + salt.size + secret.size + associatedData.size,
        )
        var o = 0
        o = writeLe32(buf, o, params.parallelism)
        o = writeLe32(buf, o, params.tagLength)
        o = writeLe32(buf, o, params.memoryKiB)
        o = writeLe32(buf, o, params.iterations)
        o = writeLe32(buf, o, VERSION)
        o = writeLe32(buf, o, TYPE_ID)
        o = writeLe32(buf, o, password.size)
        password.copyInto(buf, o); o += password.size
        o = writeLe32(buf, o, salt.size)
        salt.copyInto(buf, o); o += salt.size
        o = writeLe32(buf, o, secret.size)
        secret.copyInto(buf, o); o += secret.size
        o = writeLe32(buf, o, associatedData.size)
        associatedData.copyInto(buf, o)
        return Blake2b.digest(buf, 64)
    }

    private fun fillFirstBlock(dest: LongArray, h0: ByteArray, lane: Int, index: Int) {
        val input = ByteArray(72)
        h0.copyInto(input)
        writeLe32(input, 64, index)
        writeLe32(input, 68, lane)
        bytesToBlock(hashVariable(input, BLOCK_BYTES), dest)
    }

    /** Argon2 H' variable-length hash. */
    internal fun hashVariable(input: ByteArray, outLen: Int): ByteArray {
        val prefix = ByteArray(4 + input.size)
        writeLe32(prefix, 0, outLen)
        input.copyInto(prefix, 4)
        if (outLen <= 64) return Blake2b.digest(prefix, outLen)

        val r = (outLen + 31) / 32 - 2
        val out = ByteArray(outLen)
        var v = Blake2b.digest(prefix, 64)
        v.copyInto(out, 0, 0, 32)
        var written = 32
        for (i in 2..r) {
            v = Blake2b.digest(v, 64)
            v.copyInto(out, written, 0, 32)
            written += 32
        }
        val lastLen = outLen - written
        v = Blake2b.digest(v, lastLen)
        v.copyInto(out, written)
        return out
    }

    private fun nextAddresses(addressBlock: LongArray, inputBlock: LongArray, zeroBlock: LongArray) {
        compress(addressBlock, zeroBlock, inputBlock, xor = false)
        compress(addressBlock, zeroBlock, addressBlock, xor = false)
    }

    private fun referenceIndex(
        pass: Int,
        slice: Int,
        index: Int,
        laneLength: Int,
        segmentLength: Int,
        sameLane: Boolean,
        pseudoRand: Long,
    ): Int {
        val referenceAreaSize = when {
            pass == 0 -> {
                if (slice == 0) index - 1
                else if (sameLane) slice * segmentLength + index - 1
                else slice * segmentLength + if (index == 0) -1 else 0
            }
            sameLane -> laneLength - segmentLength + index - 1
            else -> laneLength - segmentLength + if (index == 0) -1 else 0
        }
        val relative = relativeIndex(pseudoRand, referenceAreaSize)
        val start = if (pass != 0 && slice != SYNC_POINTS - 1) (slice + 1) * segmentLength else 0
        return (start + relative) % laneLength
    }

    private fun relativeIndex(pseudoRand: Long, referenceAreaSize: Int): Int {
        val j1 = pseudoRand and 0xffffffffL
        var x = (j1 * j1) ushr 32
        x = referenceAreaSize.toLong() - 1 - ((referenceAreaSize.toLong() * x) ushr 32)
        return x.toInt()
    }

    private fun compress(dest: LongArray, prev: LongArray, ref: LongArray, xor: Boolean) {
        val r = LongArray(QWORDS)
        val q = LongArray(QWORDS)
        for (i in 0 until QWORDS) {
            r[i] = prev[i] xor ref[i]
            q[i] = r[i]
        }
        for (i in 0 until 8) {
            permute(
                q,
                16 * i, 16 * i + 1, 16 * i + 2, 16 * i + 3,
                16 * i + 4, 16 * i + 5, 16 * i + 6, 16 * i + 7,
                16 * i + 8, 16 * i + 9, 16 * i + 10, 16 * i + 11,
                16 * i + 12, 16 * i + 13, 16 * i + 14, 16 * i + 15,
            )
        }
        for (i in 0 until 8) {
            permute(
                q,
                2 * i, 2 * i + 1, 2 * i + 16, 2 * i + 17,
                2 * i + 32, 2 * i + 33, 2 * i + 48, 2 * i + 49,
                2 * i + 64, 2 * i + 65, 2 * i + 80, 2 * i + 81,
                2 * i + 96, 2 * i + 97, 2 * i + 112, 2 * i + 113,
            )
        }
        for (i in 0 until QWORDS) {
            dest[i] = if (xor) dest[i] xor q[i] xor r[i] else q[i] xor r[i]
        }
    }

    private fun permute(
        b: LongArray,
        i0: Int, i1: Int, i2: Int, i3: Int,
        i4: Int, i5: Int, i6: Int, i7: Int,
        i8: Int, i9: Int, i10: Int, i11: Int,
        i12: Int, i13: Int, i14: Int, i15: Int,
    ) {
        b[i0] = f(b[i0], b[i4]); b[i12] = rotr(b[i12] xor b[i0], 32)
        b[i8] = f(b[i8], b[i12]); b[i4] = rotr(b[i4] xor b[i8], 24)
        b[i0] = f(b[i0], b[i4]); b[i12] = rotr(b[i12] xor b[i0], 16)
        b[i8] = f(b[i8], b[i12]); b[i4] = rotr(b[i4] xor b[i8], 63)

        b[i1] = f(b[i1], b[i5]); b[i13] = rotr(b[i13] xor b[i1], 32)
        b[i9] = f(b[i9], b[i13]); b[i5] = rotr(b[i5] xor b[i9], 24)
        b[i1] = f(b[i1], b[i5]); b[i13] = rotr(b[i13] xor b[i1], 16)
        b[i9] = f(b[i9], b[i13]); b[i5] = rotr(b[i5] xor b[i9], 63)

        b[i2] = f(b[i2], b[i6]); b[i14] = rotr(b[i14] xor b[i2], 32)
        b[i10] = f(b[i10], b[i14]); b[i6] = rotr(b[i6] xor b[i10], 24)
        b[i2] = f(b[i2], b[i6]); b[i14] = rotr(b[i14] xor b[i2], 16)
        b[i10] = f(b[i10], b[i14]); b[i6] = rotr(b[i6] xor b[i10], 63)

        b[i3] = f(b[i3], b[i7]); b[i15] = rotr(b[i15] xor b[i3], 32)
        b[i11] = f(b[i11], b[i15]); b[i7] = rotr(b[i7] xor b[i11], 24)
        b[i3] = f(b[i3], b[i7]); b[i15] = rotr(b[i15] xor b[i3], 16)
        b[i11] = f(b[i11], b[i15]); b[i7] = rotr(b[i7] xor b[i11], 63)

        b[i0] = f(b[i0], b[i5]); b[i15] = rotr(b[i15] xor b[i0], 32)
        b[i10] = f(b[i10], b[i15]); b[i5] = rotr(b[i5] xor b[i10], 24)
        b[i0] = f(b[i0], b[i5]); b[i15] = rotr(b[i15] xor b[i0], 16)
        b[i10] = f(b[i10], b[i15]); b[i5] = rotr(b[i5] xor b[i10], 63)

        b[i1] = f(b[i1], b[i6]); b[i12] = rotr(b[i12] xor b[i1], 32)
        b[i11] = f(b[i11], b[i12]); b[i6] = rotr(b[i6] xor b[i11], 24)
        b[i1] = f(b[i1], b[i6]); b[i12] = rotr(b[i12] xor b[i1], 16)
        b[i11] = f(b[i11], b[i12]); b[i6] = rotr(b[i6] xor b[i11], 63)

        b[i2] = f(b[i2], b[i7]); b[i13] = rotr(b[i13] xor b[i2], 32)
        b[i8] = f(b[i8], b[i13]); b[i7] = rotr(b[i7] xor b[i8], 24)
        b[i2] = f(b[i2], b[i7]); b[i13] = rotr(b[i13] xor b[i2], 16)
        b[i8] = f(b[i8], b[i13]); b[i7] = rotr(b[i7] xor b[i8], 63)

        b[i3] = f(b[i3], b[i4]); b[i14] = rotr(b[i14] xor b[i3], 32)
        b[i9] = f(b[i9], b[i14]); b[i4] = rotr(b[i4] xor b[i9], 24)
        b[i3] = f(b[i3], b[i4]); b[i14] = rotr(b[i14] xor b[i3], 16)
        b[i9] = f(b[i9], b[i14]); b[i4] = rotr(b[i4] xor b[i9], 63)
    }

    /** Argon2's BlaMka: a + b + 2 * trunc32(a) * trunc32(b). */
    private fun f(a: Long, b: Long): Long {
        val x = a and 0xffffffffL
        val y = b and 0xffffffffL
        return a + b + 2 * x * y
    }

    private fun xorBlock(dest: LongArray, src: LongArray) {
        for (i in dest.indices) dest[i] = dest[i] xor src[i]
    }

    private fun bytesToBlock(bytes: ByteArray, dest: LongArray) {
        for (i in 0 until QWORDS) {
            var v = 0L
            val base = i * 8
            for (b in 0 until 8) v = v or ((bytes[base + b].toLong() and 0xff) shl (8 * b))
            dest[i] = v
        }
    }

    private fun blockToBytes(block: LongArray): ByteArray {
        val out = ByteArray(BLOCK_BYTES)
        for (i in 0 until QWORDS) {
            val v = block[i]
            val base = i * 8
            for (b in 0 until 8) out[base + b] = (v ushr (8 * b)).toByte()
        }
        return out
    }

    private fun writeLe32(buf: ByteArray, offset: Int, value: Int): Int {
        buf[offset] = value.toByte()
        buf[offset + 1] = (value ushr 8).toByte()
        buf[offset + 2] = (value ushr 16).toByte()
        buf[offset + 3] = (value ushr 24).toByte()
        return offset + 4
    }

    private fun rotr(x: Long, n: Int): Long = (x ushr n) or (x shl (64 - n))
}
