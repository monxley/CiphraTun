package app.ciphratun.core.morph

/**
 * Adaptive packet-length and inter-arrival morphing.
 *
 * For every *observed* user packet the engine emits one or more
 * decisions `(L_i, Δt_i)`:
 *   - split oversized tunnel frames toward the profile's typical
 *     datagram size (QUIC ~1250 B, HTTPS ~1400 B),
 *   - pad each fragment toward an under-represented length bin
 *     (WTF-PAD style: only when the pad reduces Wasserstein distance),
 *   - delay Δt_i toward the target IAT histogram, within budget.
 *
 * There is no cover-traffic generator. Idle periods stay idle; the
 * engine never invents packets the user did not send. Splitting and
 * padding ride on real bytes only.
 */
class MorphEngine(
    val profile: MorphProfile,
) {
    private val observedLengths = Histogram(profile.lengthTarget.binEdges)
    private val observedIats = Histogram(profile.iatTarget.binEdges)

    var packetsMorphed: Long = 0
        private set
    var coverPacketsEmitted: Long = 0
        private set

    data class Observation(
        val length: Int,
        val iatMs: Int,
    )

    data class Decision(
        /** Original user-packet length this fragment belongs to. */
        val originalLength: Int,
        /** On-wire length of this fragment after split/pad. */
        val morphedLength: Int,
        val padBytes: Int,
        /** Extra delay to apply before sending, milliseconds. */
        val delayMs: Int,
        /** Always 0: this engine does not generate cover packets. */
        val coverPackets: Int = 0,
        /** Payload bytes carried by this fragment (excludes padding). */
        val payloadBytes: Int = originalLength,
    )

    fun lengthDistance(): Double = Wasserstein.distance(observedLengths, profile.lengthTarget)

    fun iatDistance(): Double = Wasserstein.distance(observedIats, profile.iatTarget)

    fun observedLengthHistogram(): Histogram = observedLengths.copy()

    fun observedIatHistogram(): Histogram = observedIats.copy()

    /**
     * Morph one observed packet into a single pad/delay decision.
     * Oversized frames are *not* split here — use [shape] for the full
     * `(L_i, Δt_i)` sequence.
     */
    fun morph(observation: Observation): Decision = shape(observation).first()

    /**
     * Shape one observed packet into the fragment sequence that should
     * go on the wire. [observation.iatMs] is the gap since the previous
     * user packet on this direction.
     */
    fun shape(observation: Observation): List<Decision> {
        if (!profile.enabled) {
            observedLengths.observe(observation.length)
            observedIats.observe(observation.iatMs)
            packetsMorphed++
            return listOf(Decision(observation.length, observation.length, 0, 0))
        }

        val payloads = split(observation.length)
        val delay = chooseDelay(observation.iatMs)
        val decisions = payloads.mapIndexed { index, payload ->
            val pad = choosePad(payload)
            val morphed = payload + pad
            val iat = if (index == 0) observation.iatMs + delay else 1
            observedLengths.observe(morphed)
            observedIats.observe(iat)
            Decision(
                originalLength = observation.length,
                morphedLength = morphed,
                padBytes = pad,
                delayMs = if (index == 0) delay else 0,
                coverPackets = 0,
                payloadBytes = payload,
            )
        }
        packetsMorphed++
        return decisions
    }

    /**
     * Idle tick. Returns no cover packets — WTF-PAD adaptive padding
     * only rides on real traffic.
     */
    fun onIdle(): List<Decision> = emptyList()

    private fun split(length: Int): List<Int> {
        val typical = typicalDatagram()
        if (length <= typical) return listOf(length)
        val parts = mutableListOf<Int>()
        var remaining = length
        while (remaining > typical && parts.size < 16) {
            parts += typical
            remaining -= typical
        }
        if (remaining > 0) parts += remaining
        return parts
    }

    /** Highest-probability target bin at or above 200 bytes. */
    private fun typicalDatagram(): Int {
        var bestBin = 0
        var bestP = -1.0
        for (i in 0 until profile.lengthTarget.bins) {
            val value = profile.lengthTarget.binValue(i)
            if (value < 200) continue
            val p = profile.lengthTarget.probability(i)
            if (p > bestP) {
                bestP = p
                bestBin = i
            }
        }
        val edge = profile.lengthTarget.binValue(bestBin)
        val next = profile.lengthTarget.binEdges.getOrElse(bestBin + 1) { edge + 1 }
        return ((edge + next) / 2).coerceAtLeast(200)
    }

    private fun choosePad(length: Int): Int {
        if (profile.maxPadBytes == 0) return 0
        val currentBin = observedLengths.binIndex(length)
        val targetBin = Wasserstein.mostDeficientBin(observedLengths, profile.lengthTarget)
        val desired = if (targetBin > currentBin) {
            profile.lengthTarget.binValue(targetBin).coerceAtLeast(length)
        } else {
            val neighbour = (currentBin + 1).coerceAtMost(observedLengths.bins - 1)
            if (observedLengths.total > 0 &&
                observedLengths.probability(currentBin) > profile.lengthTarget.probability(currentBin)
            ) {
                profile.lengthTarget.binValue(neighbour)
            } else {
                length
            }
        }
        val pad = (desired - length).coerceIn(0, profile.maxPadBytes)
        if (pad == 0) return 0
        val before = snapshotDistanceAfter(length)
        val after = snapshotDistanceAfter(length + pad)
        return if (after <= before + 1e-9) pad else 0
    }

    private fun chooseDelay(iatMs: Int): Int {
        if (profile.maxDelayMs == 0) return 0
        val targetBin = Wasserstein.mostDeficientBin(observedIats, profile.iatTarget)
        val desired = profile.iatTarget.binValue(targetBin)
        if (desired <= iatMs) return 0
        return (desired - iatMs).coerceIn(0, profile.maxDelayMs)
    }

    private fun snapshotDistanceAfter(length: Int): Double {
        val copy = observedLengths.copy()
        copy.observe(length)
        return Wasserstein.distance(copy, profile.lengthTarget)
    }
}
