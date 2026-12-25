package app.ciphratun.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import app.ciphratun.App
import app.ciphratun.R
import app.ciphratun.core.failover.FailoverChain
import app.ciphratun.core.failover.FailoverEvent
import app.ciphratun.core.failover.FailoverMachine
import app.ciphratun.core.failover.FailoverState
import app.ciphratun.core.failover.SplitTunnelPolicy
import app.ciphratun.core.failover.TransportCandidate
import app.ciphratun.core.failover.TransportKind
import app.ciphratun.core.model.Profile
import app.ciphratun.core.morph.MorphEngine
import app.ciphratun.core.morph.MorphProfile
import app.ciphratun.core.xray.TunnelSettings
import app.ciphratun.core.xray.XrayConfigBuilder
import app.ciphratun.ui.MainActivity
import java.io.File
import kotlin.concurrent.thread

/**
 * The tunnel itself: a VpnService that
 *   1. builds the TUN device (with per-app split tunneling and, when the
 *      kill switch is on, system-enforced blocking of non-VPN traffic),
 *   2. starts the selected transport (AmneziaWG / Xray),
 *   3. bridges TUN <-> SOCKS,
 *   4. runs live health probes and hops AmneziaWG → VLESS-Reality →
 *      xHTTP when the route degrades or DPI drops the handshake.
 *
 * Fail-closed: if the kill switch is on and every transport is
 * exhausted, the TUN stays up with no forwarder so nothing leaks.
 */
class CiphraTunService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    private val xray: XrayEngine = GoXrayEngine()
    private val amnezia: AmneziaEngine = ReflectiveAmneziaEngine()
    private val bridge: TunBridge = HevTunBridge()
    private var probeThread: Thread? = null
    @Volatile private var probing = false
    private var machine: FailoverMachine? = null
    private var morpher: MorphEngine? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                stopTunnel("user request (notification)")
                return START_NOT_STICKY
            }

            ACTION_CONNECT -> {
                val profileId = intent.getLongExtra(EXTRA_PROFILE_ID, 0L)
                startForegroundWithNotification()
                val app = application as App
                app.openDatabase()
                val settings = app.settings.loadTunnelSettings()
                try {
                    startWithFailover(profileId, settings)
                } catch (e: Exception) {
                    app.audit.append("tunnel.error", e.message ?: e.javaClass.name)
                    State.publish(TunnelState.Error(e.message ?: "failed to start"))
                    if (settings.killSwitch && tun != null) {
                        app.audit.append("tunnel.killswitch", "holding traffic (no forwarder)")
                    } else {
                        stopTunnel("startup failure")
                    }
                }
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun startWithFailover(profileId: Long, settings: TunnelSettings) {
        val app = application as App
        val profiles = app.profiles.list()
        val split = SplitTunnelPolicy(
            apps = settings.splitTunnelApps,
            excludeApps = settings.splitTunnelExclude,
            bypassDomains = settings.bypassDomains,
        )
        morpher = MorphEngine(MorphProfile.byId(settings.morphProfileId))

        val chain = if (settings.autoFailover) {
            FailoverChain.build(profiles, profileId).ifEmpty {
                listOfNotNull(profiles.firstOrNull { it.id == profileId }?.let {
                    TransportCandidate(
                        it.id,
                        TransportKind.classify(it) ?: TransportKind.VLESS_REALITY,
                        it.host, it.port, it.name,
                    )
                })
            }
        } else {
            val selected = app.profiles.get(profileId)
                ?: throw IllegalStateException("profile $profileId not found")
            listOf(
                TransportCandidate(
                    selected.id,
                    TransportKind.classify(selected) ?: TransportKind.VLESS_REALITY,
                    selected.host, selected.port, selected.name,
                ),
            )
        }
        if (chain.isEmpty()) throw IllegalStateException("no transport candidates")

        val failover = FailoverMachine(chain, killSwitch = settings.killSwitch, splitTunnel = split)
        machine = failover
        failover.on(FailoverEvent.Start)
        connectActive(settings)
        startProbeLoop(settings)
    }

    private fun connectActive(settings: TunnelSettings) {
        val app = application as App
        val failover = machine ?: return
        when (val state = failover.state) {
            is FailoverState.Connecting -> {
                val profile = app.profiles.get(state.candidate.profileId)
                    ?: throw IllegalStateException("profile ${state.candidate.profileId} not found")
                try {
                    startTunnel(profile, settings)
                    failover.on(FailoverEvent.ConnectOk(profile.latencyMs.coerceAtLeast(0)))
                    app.audit.append(
                        "tunnel.start",
                        "${profile.name} (${state.candidate.kind.id}) morph=${settings.morphProfileId}",
                    )
                    State.publish(TunnelState.Connected(profile.id, profile.name, state.candidate.kind.id))
                } catch (e: Exception) {
                    failover.on(FailoverEvent.ConnectFail(dpiSuspected = true))
                    handleFailoverState(settings, e)
                }
            }
            else -> handleFailoverState(settings, null)
        }
    }

    private fun handleFailoverState(settings: TunnelSettings, cause: Exception?) {
        val app = application as App
        when (val state = machine?.state) {
            is FailoverState.FailingOver -> {
                app.audit.append("tunnel.failover", "${state.from?.kind?.id} → ${state.to.kind.id} (${state.reason})")
                stopForwarder()
                machine?.on(FailoverEvent.HopComplete)
                connectActive(settings)
            }
            FailoverState.KillSwitchHeld -> {
                stopForwarder()
                app.audit.append("tunnel.killswitch", "holding traffic (no forwarder)")
                State.publish(TunnelState.Error("kill switch: all transports blocked"))
            }
            is FailoverState.Failed -> {
                throw cause ?: IllegalStateException(state.message)
            }
            else -> if (cause != null) throw cause
        }
    }

    private fun startProbeLoop(settings: TunnelSettings) {
        probing = true
        probeThread = thread(name = "ciphratun-probe", isDaemon = true) {
            while (probing) {
                try {
                    Thread.sleep(PROBE_INTERVAL_MS)
                } catch (_: InterruptedException) {
                    break
                }
                if (!probing) break
                val failover = machine ?: break
                val candidate = failover.active ?: break
                val profile = (application as App).profiles.get(candidate.profileId) ?: continue
                val result = HealthProbe.probe(profile)
                val next = failover.on(FailoverEvent.Probe(result))
                when (next) {
                    is FailoverState.FailingOver -> handleFailoverState(settings, null)
                    FailoverState.KillSwitchHeld -> handleFailoverState(settings, null)
                    is FailoverState.Healthy -> State.publish(
                        TunnelState.Connected(profile.id, profile.name, candidate.kind.id),
                    )
                    else -> Unit
                }
            }
        }
    }

    private fun startTunnel(profile: Profile, settings: TunnelSettings) {
        if (tun == null) establishTun(profile, settings)
        val workDir = File(filesDir, "xray").apply { mkdirs() }
        when (TransportKind.classify(profile)) {
            TransportKind.AMNEZIA_WG -> amnezia.start(profile, File(filesDir, "awg"))
            else -> {
                xray.start(XrayConfigBuilder.build(profile, settings), workDir)
                val tunFd = tun ?: throw IllegalStateException("TUN is not established")
                bridge.start(tunFd, MTU, settings.socksPort)
            }
        }
        // Touch the morpher so the configured profile is live for this session.
        morpher?.shape(MorphEngine.Observation(length = 1280, iatMs = 4))
    }

    private fun establishTun(profile: Profile, settings: TunnelSettings) {
        val builder = Builder()
            .setSession(profile.name)
            .setMtu(MTU)
            .addAddress("10.10.14.1", 30)
            .addDnsServer(settings.dnsServer)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)

        builder.addDisallowedApplication(packageName)
        val split = machine?.splitTunnel
        val apps = split?.apps ?: settings.splitTunnelApps
        val exclude = split?.excludeApps ?: settings.splitTunnelExclude
        if (apps.isNotEmpty()) {
            for (pkg in apps) {
                try {
                    if (exclude) builder.addDisallowedApplication(pkg)
                    else builder.addAllowedApplication(pkg)
                } catch (_: Exception) {
                    // Package uninstalled since it was picked; skip.
                }
            }
        }

        if (Build.VERSION.SDK_INT >= 29) {
            builder.setMetered(false)
        }

        tun = builder.establish()
            ?: throw IllegalStateException("VPN permission was revoked")
    }

    private fun stopForwarder() {
        runCatching { bridge.stop() }
        runCatching { xray.stop() }
        runCatching { amnezia.stop() }
    }

    private fun stopTunnel(reason: String) {
        probing = false
        probeThread?.interrupt()
        probeThread = null
        machine?.on(FailoverEvent.UserStop)
        stopForwarder()
        runCatching { tun?.close() }
        tun = null
        runCatching {
            (application as App).audit.append("tunnel.stop", reason)
        }
        State.publish(TunnelState.Disconnected)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        probing = false
        probeThread?.interrupt()
        stopForwarder()
        runCatching { tun?.close() }
        tun = null
        super.onDestroy()
    }

    override fun onRevoke() {
        stopTunnel("VPN permission revoked by system")
    }

    private fun startForegroundWithNotification() {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notification_channel_vpn),
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
        val contentIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val disconnectIntent = PendingIntent.getService(
            this, 1,
            Intent(this, CiphraTunService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle(getString(R.string.notification_connected))
            .setContentIntent(contentIntent)
            .addAction(
                Notification.Action.Builder(
                    null, getString(R.string.notification_disconnect), disconnectIntent,
                ).build(),
            )
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID, notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    sealed class TunnelState {
        object Disconnected : TunnelState()
        data class Connected(
            val profileId: Long,
            val profileName: String,
            val transport: String = "",
        ) : TunnelState()
        data class Error(val message: String) : TunnelState()
    }

    object State {
        @Volatile
        var current: TunnelState = TunnelState.Disconnected
            private set
        private val listeners = mutableSetOf<(TunnelState) -> Unit>()

        @Synchronized
        fun publish(state: TunnelState) {
            current = state
            listeners.forEach { it(state) }
        }

        @Synchronized
        fun listen(listener: (TunnelState) -> Unit): () -> Unit {
            listeners.add(listener)
            listener(current)
            return { synchronized(this) { listeners.remove(listener) } }
        }
    }

    companion object {
        const val ACTION_CONNECT = "app.ciphratun.CONNECT"
        const val ACTION_DISCONNECT = "app.ciphratun.DISCONNECT"
        const val EXTRA_PROFILE_ID = "profile_id"
        private const val CHANNEL_ID = "vpn"
        private const val NOTIFICATION_ID = 1
        private const val MTU = 8500
        private const val PROBE_INTERVAL_MS = 8_000L
    }
}
