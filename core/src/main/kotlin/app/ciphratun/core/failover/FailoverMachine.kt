package app.ciphratun.core.failover

/**
 * Live health-probe failover across AmneziaWG, VLESS-Reality and
 * xHTTP/CDN.
 *
 * Fail-closed: when the kill switch is on and every candidate is
 * exhausted, the machine enters [FailoverState.KillSwitchHeld] and
 * refuses to publish a "direct" route. Split-tunnel policy is carried
 * alongside so the VPN service can apply the same include/exclude
 * lists after a hop.
 */
class FailoverMachine(
    candidates: List<TransportCandidate>,
    val killSwitch: Boolean,
    val splitTunnel: SplitTunnelPolicy = SplitTunnelPolicy(),
    failThreshold: Int = 3,
) {
    private val chain: List<TransportCandidate> = candidates.distinctBy { it.profileId }
    private val health = HealthWindow(failThreshold = failThreshold)
    private var index: Int = 0

    var state: FailoverState = FailoverState.Idle
        private set

    val active: TransportCandidate?
        get() = chain.getOrNull(index)

    val healthSnapshot: HealthWindow get() = health

    fun on(event: FailoverEvent): FailoverState {
        state = reduce(state, event)
        return state
    }

    private fun reduce(current: FailoverState, event: FailoverEvent): FailoverState {
        return when (event) {
            FailoverEvent.Start -> {
                if (chain.isEmpty()) {
                    exhausted()
                } else {
                    index = 0
                    health.reset()
                    FailoverState.Connecting(chain[0])
                }
            }

            FailoverEvent.UserStop -> {
                health.reset()
                FailoverState.Idle
            }

            is FailoverEvent.ConnectOk -> {
                val candidate = chain.getOrNull(index)
                    ?: return exhausted()
                health.reset()
                health.record(ProbeResult(ok = true, latencyMs = event.latencyMs))
                FailoverState.Healthy(candidate)
            }

            is FailoverEvent.ConnectFail -> hopOrHold(current, dpi = event.dpiSuspected)

            is FailoverEvent.Probe -> {
                health.record(event.result)
                val candidate = chain.getOrNull(index) ?: return exhausted()
                when {
                    health.blocked -> hopOrHold(current, dpi = event.result.dpiSuspected || !event.result.ok)
                    health.degraded -> FailoverState.Degraded(candidate, health.consecutiveFailures)
                    event.result.ok -> FailoverState.Healthy(candidate)
                    else -> FailoverState.Degraded(candidate, health.consecutiveFailures)
                }
            }

            FailoverEvent.HopComplete -> {
                val candidate = chain.getOrNull(index) ?: return exhausted()
                FailoverState.Connecting(candidate)
            }
        }
    }

    private fun hopOrHold(current: FailoverState, dpi: Boolean): FailoverState {
        val from = chain.getOrNull(index)
        val next = index + 1
        if (next < chain.size) {
            index = next
            health.reset()
            val to = chain[index]
            return FailoverState.FailingOver(
                from = from,
                to = to,
                reason = if (dpi) "dpi-block" else "route-degraded",
            )
        }
        return exhausted()
    }

    private fun exhausted(): FailoverState =
        if (killSwitch) FailoverState.KillSwitchHeld
        else FailoverState.Failed("all transports exhausted")
}

sealed class FailoverState {
    data object Idle : FailoverState()
    data class Connecting(val candidate: TransportCandidate) : FailoverState()
    data class Healthy(val candidate: TransportCandidate) : FailoverState()
    data class Degraded(val candidate: TransportCandidate, val failures: Int) : FailoverState()
    data class FailingOver(
        val from: TransportCandidate?,
        val to: TransportCandidate,
        val reason: String,
    ) : FailoverState()
    /** Kill switch: TUN stays up, no forwarder, no leak to the open network. */
    data object KillSwitchHeld : FailoverState()
    data class Failed(val message: String) : FailoverState()
}

sealed class FailoverEvent {
    data object Start : FailoverEvent()
    data object UserStop : FailoverEvent()
    data class ConnectOk(val latencyMs: Long = 0) : FailoverEvent()
    data class ConnectFail(val dpiSuspected: Boolean = false) : FailoverEvent()
    data class Probe(val result: ProbeResult) : FailoverEvent()
    data object HopComplete : FailoverEvent()
}
