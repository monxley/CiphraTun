package app.ciphratun.core.morph

import kotlin.math.abs

/**
 * 1-D Wasserstein (earth-mover) distance between two histograms that
 * share the same bin edges. W1 = Σ |CDF_a(i) − CDF_b(i)| · Δ_i, which
 * is the minimum mass that must be moved to turn one length/IAT
 * distribution into the other — the alignment metric ML-DPI classifiers
 * implicitly punish when a tunnel's histogram sits far from HTTPS/QUIC.
 */
object Wasserstein {

    fun distance(a: Histogram, b: Histogram): Double {
        require(a.binEdges.contentEquals(b.binEdges)) { "histograms must share bin edges" }
        if (a.total == 0L && b.total == 0L) return 0.0
        val cdfA = a.cdf()
        val cdfB = b.cdf()
        var dist = 0.0
        for (i in 0 until a.bins) {
            val width = (a.binEdges[i + 1] - a.binEdges[i]).toDouble()
            dist += abs(cdfA[i] - cdfB[i]) * width
        }
        return dist
    }

    /**
     * Target bin whose probability mass is most under-represented in
     * [observed] relative to [target]. Padding/delay decisions pull
     * samples toward this bin.
     */
    fun mostDeficientBin(observed: Histogram, target: Histogram): Int {
        require(observed.binEdges.contentEquals(target.binEdges))
        var best = 0
        var bestGap = Double.NEGATIVE_INFINITY
        for (i in 0 until target.bins) {
            val gap = target.probability(i) - observed.probability(i)
            if (gap > bestGap) {
                bestGap = gap
                best = i
            }
        }
        return best
    }
}
