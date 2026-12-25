package app.ciphratun.core.morph

/**
 * Discrete histogram over fixed bins. Used for packet lengths and
 * inter-arrival times so two traffic traces can be compared with
 * Wasserstein (earth-mover) distance.
 */
class Histogram(
    val binEdges: IntArray,
    counts: LongArray? = null,
) {
    val counts: LongArray = counts?.copyOf() ?: LongArray(binCount(binEdges))
    var total: Long = this.counts.sum()
        private set

    init {
        require(binEdges.size >= 2) { "histogram needs at least two edges" }
        require(this.counts.size == binCount(binEdges)) { "count/bin size mismatch" }
        for (i in 1 until binEdges.size) {
            require(binEdges[i] > binEdges[i - 1]) { "bin edges must be strictly increasing" }
        }
    }

    val bins: Int get() = counts.size

    fun observe(value: Int) {
        counts[binIndex(value)]++
        total++
    }

    fun probability(bin: Int): Double =
        if (total == 0L) 0.0 else counts[bin].toDouble() / total.toDouble()

    fun probabilities(): DoubleArray = DoubleArray(bins) { probability(it) }

    fun cdf(): DoubleArray {
        val out = DoubleArray(bins)
        var acc = 0.0
        for (i in 0 until bins) {
            acc += probability(i)
            out[i] = acc
        }
        return out
    }

    fun binIndex(value: Int): Int {
        if (value <= binEdges.first()) return 0
        if (value >= binEdges.last()) return bins - 1
        var lo = 0
        var hi = binEdges.size - 1
        while (lo < hi - 1) {
            val mid = (lo + hi) ushr 1
            if (value < binEdges[mid]) hi = mid else lo = mid
        }
        return lo
    }

    /** Representative value of [bin] (left edge, clamped to the last finite edge). */
    fun binValue(bin: Int): Int = binEdges[bin.coerceIn(0, bins - 1)]

    fun copy(): Histogram = Histogram(binEdges, counts)

    companion object {
        fun binCount(edges: IntArray): Int = edges.size - 1

        fun fromSamples(edges: IntArray, samples: Iterable<Int>): Histogram {
            val h = Histogram(edges)
            for (s in samples) h.observe(s)
            return h
        }

        /** Length bins covering typical QUIC/HTTPS datagrams up to a jumbo TUN MTU. */
        val LENGTH_EDGES: IntArray = intArrayOf(
            0, 40, 80, 120, 200, 300, 400, 600, 800, 1000, 1200, 1280, 1400, 1500, 8500,
        )

        /** Inter-arrival bins in milliseconds, from intra-burst gaps to idle. */
        val IAT_EDGES: IntArray = intArrayOf(
            0, 1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 5000,
        )
    }
}
