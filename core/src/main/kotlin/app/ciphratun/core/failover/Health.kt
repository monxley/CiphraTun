package app.ciphratun.core.failover

/** Outcome of one live health probe against the active transport. */
data class ProbeResult(
    val ok: Boolean,
    val latencyMs: Long = -1,
    /** Handshake reset, TLS alert, or repeated timeout — typical DPI drop. */
    val dpiSuspected: Boolean = false,
    val detail: String = "",
)

/**
 * Rolling health of the active route. The VPN service feeds probe
 * results in; the failover machine consumes [degraded] / [blocked].
 */
class HealthWindow(
    private val failThreshold: Int = 3,
    private val latencyBudgetMs: Long = 2_500,
) {
    var consecutiveFailures: Int = 0
        private set
    var consecutiveSuccesses: Int = 0
        private set
    var lastLatencyMs: Long = -1
        private set
    var dpiHits: Int = 0
        private set

    val degraded: Boolean
        get() = consecutiveFailures in 1 until failThreshold ||
            (lastLatencyMs >= 0 && lastLatencyMs > latencyBudgetMs)

    val blocked: Boolean
        get() = consecutiveFailures >= failThreshold || dpiHits >= failThreshold

    fun record(result: ProbeResult) {
        lastLatencyMs = result.latencyMs
        if (result.ok && !result.dpiSuspected && (result.latencyMs < 0 || result.latencyMs <= latencyBudgetMs)) {
            consecutiveSuccesses++
            consecutiveFailures = 0
            dpiHits = 0
        } else {
            consecutiveFailures++
            consecutiveSuccesses = 0
            if (result.dpiSuspected || !result.ok) dpiHits++
        }
    }

    fun reset() {
        consecutiveFailures = 0
        consecutiveSuccesses = 0
        lastLatencyMs = -1
        dpiHits = 0
    }
}
