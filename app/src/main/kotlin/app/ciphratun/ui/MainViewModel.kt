package app.ciphratun.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import app.ciphratun.App
import app.ciphratun.core.model.Profile
import app.ciphratun.core.parser.ShareLink
import app.ciphratun.core.xray.TunnelSettings
import app.ciphratun.data.AuditRepository
import app.ciphratun.data.SubscriptionRepository
import app.ciphratun.net.PingTester
import app.ciphratun.net.SubscriptionFetcher
import app.ciphratun.vpn.CiphraTunService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val app get() = getApplication<App>()

    data class UiState(
        val ready: Boolean = false,
        val profiles: List<Profile> = emptyList(),
        val subscriptions: List<SubscriptionRepository.Sub> = emptyList(),
        val auditEntries: List<AuditRepository.Entry> = emptyList(),
        val tunnelSettings: TunnelSettings = TunnelSettings(),
        val selectedProfileId: Long = 0,
        val tunnel: CiphraTunService.TunnelState = CiphraTunService.TunnelState.Disconnected,
        val snackbar: String? = null,
        val unlockError: Boolean = false,
        val namespace: String = "",
    )

    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state

    private var unlisten: (() -> Unit)? = null

    init {
        unlisten = CiphraTunService.State.listen { tunnelState ->
            _state.value = _state.value.copy(tunnel = tunnelState)
        }
    }

    override fun onCleared() {
        unlisten?.invoke()
    }

    fun vaultInitialized(): Boolean = app.vaultInitialized()

    fun setupPins(realPin: String, decoyPin: String) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                app.initializeVault(realPin.toCharArray(), decoyPin.toCharArray())
                app.openDatabase(realPin.toCharArray())
                refreshAll()
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    _state.value = _state.value.copy(snackbar = e.message ?: "PIN setup failed")
                }
            }
        }
    }

    /** Opens the sealed DB off the main thread, then loads everything. */
    fun initialize(pin: String) {
        if (_state.value.ready) return
        viewModelScope.launch(Dispatchers.IO) {
            try {
                app.openDatabase(pin.toCharArray())
                refreshAll()
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    _state.value = _state.value.copy(
                        snackbar = e.message ?: "unlock failed",
                        unlockError = true,
                    )
                }
            }
        }
    }

    fun panicWipe() {
        viewModelScope.launch(Dispatchers.IO) {
            app.panicWipe()
            withContext(Dispatchers.Main) {
                _state.value = UiState(snackbar = "Panic wipe complete")
            }
        }
    }

    private suspend fun refreshAll(snackbar: String? = null) {
        val profiles = app.profiles.list()
        val subs = app.subscriptions.list()
        val audit = app.audit.list()
        val settings = app.settings.loadTunnelSettings()
        val selected = app.settings.selectedProfileId
        val ns = app.unlockedNamespace?.name?.lowercase().orEmpty()
        withContext(Dispatchers.Main) {
            _state.value = _state.value.copy(
                ready = true,
                profiles = profiles,
                subscriptions = subs,
                auditEntries = audit,
                tunnelSettings = settings,
                selectedProfileId = selected,
                snackbar = snackbar ?: _state.value.snackbar,
                unlockError = false,
                namespace = ns,
            )
        }
    }

    fun consumeSnackbar() {
        _state.value = _state.value.copy(snackbar = null)
    }

    private fun toast(message: String) {
        _state.value = _state.value.copy(snackbar = message)
    }

    fun importShareLinks(text: String) {
        viewModelScope.launch(Dispatchers.IO) {
            var imported = 0
            var failed = 0
            for (line in text.lines().map { it.trim() }.filter { it.contains("://") }) {
                try {
                    app.profiles.add(ShareLink.parse(line))
                    imported++
                } catch (_: Exception) {
                    failed++
                }
            }
            refreshAll(
                when {
                    imported > 0 && failed == 0 -> "Imported $imported profile(s)"
                    imported > 0 -> "Imported $imported, rejected $failed"
                    else -> "No valid share links found"
                },
            )
        }
    }

    fun selectProfile(id: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            app.settings.selectedProfileId = id
            refreshAll()
        }
    }

    fun deleteProfile(id: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            app.profiles.delete(id)
            refreshAll()
        }
    }

    fun shareLinkFor(profile: Profile): String = ShareLink.format(profile)

    fun pingProfile(profile: Profile) {
        viewModelScope.launch(Dispatchers.IO) {
            val ms = PingTester.tcpPingMs(profile)
            app.profiles.setLatency(profile.id, ms)
            refreshAll(if (ms >= 0) "${profile.name}: ${ms} ms" else "${profile.name}: unreachable")
        }
    }

    fun pingAll() {
        viewModelScope.launch(Dispatchers.IO) {
            for (p in _state.value.profiles) {
                app.profiles.setLatency(p.id, PingTester.tcpPingMs(p))
            }
            refreshAll("Latency test finished")
        }
    }

    fun addSubscription(name: String, url: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val sub = app.subscriptions.add(name, url)
            refreshSubscription(sub)
        }
    }

    fun refreshSubscription(sub: SubscriptionRepository.Sub) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val body = SubscriptionFetcher.fetch(sub.url)
                val (imported, rejected) = app.subscriptions.applyFetchedBody(sub, body)
                refreshAll("${sub.name}: $imported profiles" + if (rejected > 0) ", $rejected rejected" else "")
            } catch (e: Exception) {
                refreshAll("${sub.name}: ${e.message}")
            }
        }
    }

    fun deleteSubscription(id: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            app.subscriptions.delete(id)
            refreshAll()
        }
    }

    fun saveSettings(settings: TunnelSettings) {
        viewModelScope.launch(Dispatchers.IO) {
            app.settings.saveTunnelSettings(settings)
            app.audit.append("settings.update", "tunnel settings changed")
            refreshAll("Settings saved")
        }
    }

    fun refreshAudit() {
        viewModelScope.launch(Dispatchers.IO) { refreshAll() }
    }

    fun notify(message: String) = toast(message)
}
