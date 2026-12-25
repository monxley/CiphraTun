package app.ciphratun.core.morph

/**
 * A named morphing profile: target histograms for packet length L_i and
 * inter-arrival Δt_i, plus budgets so the engine never turns into
 * constant cover traffic.
 *
 * Built-in profiles approximate public measurements of Chrome QUIC and
 * HTTPS bursts. Operators can ship a custom profile per outbound.
 */
data class MorphProfile(
    val id: String,
    val lengthTarget: Histogram,
    val iatTarget: Histogram,
    /** Maximum padding bytes added to one packet. */
    val maxPadBytes: Int,
    /** Maximum extra delay in milliseconds added to one packet. */
    val maxDelayMs: Int,
    /**
     * When true the engine may emit a pad/delay decision; when false it
     * is an identity transform (morphing off).
     */
    val enabled: Boolean = true,
) {
    init {
        require(maxPadBytes >= 0)
        require(maxDelayMs >= 0)
        require(lengthTarget.binEdges.contentEquals(Histogram.LENGTH_EDGES))
        require(iatTarget.binEdges.contentEquals(Histogram.IAT_EDGES))
    }

    companion object {
        val OFF = MorphProfile(
            id = "off",
            lengthTarget = Histogram.fromSamples(Histogram.LENGTH_EDGES, listOf(1400)),
            iatTarget = Histogram.fromSamples(Histogram.IAT_EDGES, listOf(1)),
            maxPadBytes = 0,
            maxDelayMs = 0,
            enabled = false,
        )

        /**
         * Chrome QUIC: short ACKs around 40–80 B, Handshake/Initial near
         * 1200–1250 B, application data clustered at 1200 B, tight
         * intra-burst IATs of a few milliseconds.
         */
        val QUIC_CHROME: MorphProfile = MorphProfile(
            id = "quic-chrome",
            lengthTarget = Histogram.fromSamples(
                Histogram.LENGTH_EDGES,
                buildList {
                    repeat(18) { add(48) }
                    repeat(10) { add(80) }
                    repeat(8) { add(120) }
                    repeat(6) { add(300) }
                    repeat(8) { add(600) }
                    repeat(12) { add(1200) }
                    repeat(22) { add(1250) }
                    repeat(16) { add(1280) }
                },
            ),
            iatTarget = Histogram.fromSamples(
                Histogram.IAT_EDGES,
                buildList {
                    repeat(30) { add(1) }
                    repeat(22) { add(2) }
                    repeat(14) { add(4) }
                    repeat(10) { add(8) }
                    repeat(8) { add(16) }
                    repeat(6) { add(32) }
                    repeat(4) { add(64) }
                    repeat(3) { add(128) }
                    repeat(2) { add(256) }
                    repeat(1) { add(512) }
                },
            ),
            maxPadBytes = 256,
            maxDelayMs = 24,
        )

        /**
         * Chrome HTTPS/TLS: more mid-size records (TLS app-data 200–1400),
         * slightly looser IATs than QUIC, still bursty.
         */
        val HTTPS_CHROME: MorphProfile = MorphProfile(
            id = "https-chrome",
            lengthTarget = Histogram.fromSamples(
                Histogram.LENGTH_EDGES,
                buildList {
                    repeat(8) { add(60) }
                    repeat(10) { add(100) }
                    repeat(12) { add(200) }
                    repeat(14) { add(400) }
                    repeat(12) { add(600) }
                    repeat(10) { add(800) }
                    repeat(10) { add(1000) }
                    repeat(12) { add(1400) }
                    repeat(12) { add(1500) }
                },
            ),
            iatTarget = Histogram.fromSamples(
                Histogram.IAT_EDGES,
                buildList {
                    repeat(16) { add(1) }
                    repeat(18) { add(2) }
                    repeat(16) { add(4) }
                    repeat(14) { add(8) }
                    repeat(12) { add(16) }
                    repeat(10) { add(32) }
                    repeat(6) { add(64) }
                    repeat(4) { add(128) }
                    repeat(2) { add(256) }
                    repeat(2) { add(512) }
                },
            ),
            maxPadBytes = 320,
            maxDelayMs = 32,
        )

        fun byId(id: String): MorphProfile = when (id) {
            OFF.id -> OFF
            QUIC_CHROME.id -> QUIC_CHROME
            HTTPS_CHROME.id -> HTTPS_CHROME
            else -> QUIC_CHROME
        }

        val ALL: List<MorphProfile> = listOf(OFF, QUIC_CHROME, HTTPS_CHROME)
    }
}
