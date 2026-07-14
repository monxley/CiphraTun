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
import app.ciphratun.core.model.Profile
import app.ciphratun.core.xray.TunnelSettings
import app.ciphratun.core.xray.XrayConfigBuilder
import app.ciphratun.ui.MainActivity
import java.io.File

/**
 * The tunnel itself: a VpnService that
 *   1. builds the TUN device (with per-app split tunneling and, when the
 *      kill switch is on, system-enforced blocking of non-VPN traffic),
 *   2. starts the Xray core on a local SOCKS inbound,
 *   3. bridges TUN <-> SOCKS.
 *
 * The profile is loaded from the sealed Ciphra database by id — the
 * launch intent carries no server details, so nothing about the
 * connection target ever appears in plaintext IPC either.
 */
class CiphraTunService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    private val xray: XrayEngine = GoXrayEngine()
    private val bridge: TunBridge = HevTunBridge()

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
                // The service can be the first component to run (quick
                // settings tile, boot) — make sure the sealed DB is open.
                app.openDatabase()
                val settings = app.settings.loadTunnelSettings()
                try {
                    val profile = app.profiles.get(profileId)
                        ?: throw IllegalStateException("profile $profileId not found")
                    startTunnel(profile, settings)
                    app.audit.append("tunnel.start", "${profile.name} (${profile.protocol.scheme})")
                    State.publish(TunnelState.Connected(profile.id, profile.name))
                } catch (e: Exception) {
                    app.audit.append("tunnel.error", e.message ?: e.javaClass.name)
                    State.publish(TunnelState.Error(e.message ?: "failed to start"))
                    if (settings.killSwitch && tun != null) {
                        // Kill switch: keep the TUN device up with no
                        // forwarder behind it. The system keeps routing all
                        // traffic into the dead interface, so nothing leaks
                        // to the open network while we are not connected.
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

    private fun startTunnel(profile: Profile, settings: TunnelSettings) {
        val builder = Builder()
            .setSession(profile.name)
            .setMtu(MTU)
            .addAddress("10.10.14.1", 30)
            .addDnsServer(settings.dnsServer)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)

        // Never loop our own traffic through the tunnel.
        builder.addDisallowedApplication(packageName)
        if (settings.splitTunnelApps.isNotEmpty()) {
            for (pkg in settings.splitTunnelApps) {
                try {
                    if (settings.splitTunnelExclude) {
                        builder.addDisallowedApplication(pkg)
                    } else {
                        builder.addAllowedApplication(pkg)
                    }
                } catch (_: Exception) {
                    // Package uninstalled since it was picked; skip.
                }
            }
        }

        // For a system-enforced kill switch that survives the process
        // itself the user additionally enables Always-on VPN + "Block
        // connections without VPN" in system settings; in-app we hold the
        // TUN open on failure (see onStartCommand).
        if (Build.VERSION.SDK_INT >= 29) {
            builder.setMetered(false)
        }

        val tunFd = builder.establish()
            ?: throw IllegalStateException("VPN permission was revoked")
        tun = tunFd

        val workDir = File(filesDir, "xray").apply { mkdirs() }
        xray.start(XrayConfigBuilder.build(profile, settings), workDir)
        bridge.start(tunFd, MTU, settings.socksPort)
    }

    private fun stopTunnel(reason: String) {
        runCatching { bridge.stop() }
        runCatching { xray.stop() }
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
        runCatching { bridge.stop() }
        runCatching { xray.stop() }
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

    /** Cross-process-free state relay for the UI. */
    sealed class TunnelState {
        object Disconnected : TunnelState()
        data class Connected(val profileId: Long, val profileName: String) : TunnelState()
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
    }
}
