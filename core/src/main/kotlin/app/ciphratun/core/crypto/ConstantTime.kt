package app.ciphratun.core.crypto

/** Constant-time helpers so PIN / tag checks do not leak via early exit. */
object ConstantTime {
    fun equal(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) diff = diff or (a[i].toInt() xor b[i].toInt())
        return diff == 0
    }

    fun wipe(vararg arrays: ByteArray) {
        for (a in arrays) a.fill(0)
    }
}
